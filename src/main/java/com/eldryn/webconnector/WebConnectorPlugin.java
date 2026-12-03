package com.eldryn.webconnector;

import com.eldryn.webconnector.api.*;
import com.eldryn.webconnector.config.*;
import com.eldryn.webconnector.core.*;
import com.eldryn.webconnector.events.*;
import com.eldryn.webconnector.http.*;
import org.bukkit.*;
import org.bukkit.command.*;
import org.bukkit.entity.Player;
import org.bukkit.event.*;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.plugin.ServicePriority;
import org.bukkit.plugin.java.JavaPlugin;
import org.bukkit.configuration.file.YamlConfiguration;
import java.nio.file.*;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

public final class WebConnectorPlugin extends JavaPlugin implements Listener, TabExecutor {
    private volatile PluginSettings settings;
    private ActionService actions;
    private PlatformScheduler scheduler;
    private volatile HttpGateway gateway;
    private volatile WebhookDispatcher webhooks;
    private volatile Listener eventListener;
    private volatile boolean stopping;
    private final ExecutorService io = Executors.newSingleThreadExecutor(task -> new Thread(task, "WebConnector-plugin-io"));
    private final AtomicBoolean reloading = new AtomicBoolean();
    private record Reload(PluginSettings settings, List<ActionDefinition> actions) { }
    @Override public void onEnable() {
        try {
            scheduler = new PlatformScheduler(this);
            PlayerDirectory players = new PlayerDirectory();
            actions = new ActionService(scheduler, getLogger(), (type, payload) -> {
                WebhookDispatcher dispatcher = webhooks;
                if (dispatcher != null) dispatcher.publish(type, payload);
            }, players);
            Bukkit.getServicesManager().register(WebConnectorAPI.class, actions, this, ServicePriority.Normal);
            Bukkit.getPluginManager().registerEvents(this, this);
            Objects.requireNonNull(getCommand("webconnector")).setExecutor(this);
            Objects.requireNonNull(getCommand("webconnector")).setTabCompleter(this);
            scheduler.everyGlobalTick(actions::tick);
            scheduler.onMainThread(() -> {
                if (stopping) return;
                try {
                    for (Player player : Bukkit.getOnlinePlayers()) scheduler.observe(player, actions);
                    Path world = Bukkit.getWorlds().get(0).getWorldFolder().toPath();
                    io.execute(() -> bootstrap(players, world));
                } catch (RuntimeException e) { CompletableFuture.runAsync(() -> startupFailed(e)); }
            });
        } catch (RuntimeException e) {
            getLogger().log(java.util.logging.Level.SEVERE, "WebConnector could not initialize its platform scheduler", e);
            Bukkit.getPluginManager().disablePlugin(this);
        }
    }

    private void bootstrap(PlayerDirectory players, Path world) {
        try {
            if (stopping) return;
            boolean firstStart = !getDataFolder().toPath().resolve("config.yml").toFile().exists();
            saveDefaultConfig();
            if (firstStart) {
                byte[] secret = new byte[32]; new SecureRandom().nextBytes(secret);
                getConfig().set("security.shared-secret", HexFormat.of().formatHex(secret)); saveConfig();
                getLogger().info("Generated API secret in config.yml. Keep this file private.");
            }
            PluginSettings candidate = readSettings();
            actions.replaceConfigured(compileActions(candidate));
            if (stopping) return;
            settings = candidate;
            webhooks = new WebhookDispatcher(candidate.serverName(), candidate.serverId(), candidate.webhookCapacity(), candidate.webhookAttempts(),
                    Duration.ofSeconds(candidate.webhookTimeout()), candidate.webhookBackoff(), getLogger());
            webhooks.routes(candidate.routes());
            gateway = new HttpGateway(actions, candidate.security(), candidate.http(), candidate.httpLimits(),
                    new HttpGateway.ServerInfo(candidate.serverId(), candidate.serverName(), getDescription().getVersion(), candidate.deferred().enabled()));
            gateway.start();
            getLogger().info("HTTP API listening on " + candidate.http().host() + ":" + gateway.port() + candidate.http().path() + " (recovering journal)");
            CompletableFuture<Void> eventsReady = new CompletableFuture<>();
            scheduler.onMainThread(() -> {
                if (stopping) return;
                try {
                    eventListener = registerEvents(candidate);
                    eventsReady.complete(null);
                } catch (RuntimeException e) { eventsReady.completeExceptionally(e); }
            });
            try { players.loadHistory(world, Path.of("usercache.json")); }
            catch (java.io.IOException e) { getLogger().warning("Could not load all local player history: " + e.getMessage()); }
            if (stopping) return;
            OperationStore journal = new OperationStore(getDataFolder().toPath().resolve("operations"), candidate.journalCapacity(), () -> stopping);
            actions.recover(journal, candidate.workerThreads(), candidate.actionQueue(), candidate.keyLimit(),
                    candidate.actionLimit(), candidate.deferred(), candidate.serverId());
            eventsReady.thenCompose(ignored -> actions.startDeferred(() -> {})).thenCompose(ignored -> actions.ready()).whenComplete((ignored, failure) -> {
                if (stopping) return;
                if (failure == null) getLogger().info("WebConnector journal recovered; actions are ready");
                else CompletableFuture.runAsync(() -> startupFailed(failure));
            });
        } catch (Exception e) {
            if (!stopping) startupFailed(e);
        }
    }

    private void startupFailed(Throwable failure) {
        if (stopping) return;
        actions.startupFailed(failure);
        getLogger().severe("WebConnector could not start. Check config-version, authentication, action schemas, journal integrity and port availability. See docs/TROUBLESHOOTING.md.");
        if (failure.getMessage() != null && failure.getMessage().startsWith("Configuration version 2 is required.")) getLogger().severe(failure.getMessage());
        if (gateway == null && !stopping) scheduler.onMainThread(() -> Bukkit.getPluginManager().disablePlugin(this));
    }
    private PluginSettings readSettings() throws Exception {
        YamlConfiguration yaml = new YamlConfiguration(); yaml.load(getDataFolder().toPath().resolve("config.yml").toFile()); return PluginSettings.read(yaml);
    }
    private List<ActionDefinition> compileActions(PluginSettings candidate) throws Exception {
        FileGuard files = new FileGuard(Path.of("."), candidate.fileRoots(), List.of(getDataFolder().toPath(), getFile().toPath()), candidate.deleteEnabled());
        List<ActionDefinition> definitions = new ArrayList<>();
        for (PluginSettings.ConfiguredAction a : candidate.actions()) {
            for (String file : a.files()) files.validate(file);
            definitions.add(a.builder().asyncHandler(context -> executeConfigured(a, files, context)).build());
        }
        return definitions;
    }

    private CompletionStage<ActionResult> executeConfigured(PluginSettings.ConfiguredAction action, FileGuard files, ActionContext context) {
        List<String> commands = action.commands().stream().map(c -> CommandTemplate.render(c, context.action(), context.payload())).toList();
        if (action.files().isEmpty()) {
            ActionResult result = dispatchCommands(commands, context);
            if (result.successful()) scheduleShutdown(action, context);
            return CompletableFuture.completedFuture(result);
        }
        return CompletableFuture.runAsync(() -> {
            checkEffect(context);
            for (String file : action.files()) try { files.validate(file); }
            catch (java.io.IOException e) { throw new CompletionException(e); }
        }, io).thenCompose(ignored -> {
            CompletableFuture<ActionResult> result = new CompletableFuture<>();
            scheduler.onMainThread(() -> {
                try { result.complete(dispatchCommands(commands, context)); }
                catch (RuntimeException e) { result.completeExceptionally(e); }
            });
            return result;
        }).thenApplyAsync(result -> {
            if (result.successful()) {
                for (String file : action.files()) {
                    checkEffect(context);
                    try { files.delete(file); }
                    catch (java.io.IOException e) { throw new CompletionException(e); }
                }
                scheduleShutdown(action, context);
            }
            return result;
        }, io);
    }

    private ActionResult dispatchCommands(List<String> commands, ActionContext context) {
        for (String command : commands) {
            checkEffect(context);
            if (!Bukkit.dispatchCommand(Bukkit.getConsoleSender(), command)) {
                return ActionResult.failure("command_failed", "A configured command was not accepted; earlier commands may have completed");
            }
        }
        return commands.isEmpty() ? ActionResult.success() : ActionResult.commandDispatch();
    }

    private void scheduleShutdown(PluginSettings.ConfiguredAction action, ActionContext context) {
        if (action.shutdown()) {
            checkEffect(context);
            scheduler.afterGlobalTicks(action.shutdownDelay(), Bukkit::shutdown);
        }
    }

    private void checkEffect(ActionContext context) {
        if (stopping) throw new IllegalStateException("WebConnector is stopping");
        context.checkDeadline();
    }
    private void reloadConnector(CommandSender sender) {
        if (!reloading.compareAndSet(false, true)) { sender.sendMessage("WebConnector reload is already running."); return; }
        PluginSettings active = settings;
        Consumer<Runnable> reply = scheduler.replyTo(sender);
        CompletableFuture.supplyAsync(() -> {
            try {
                PluginSettings candidate = readSettings();
                if (!active.sameRuntime(candidate)) throw new IllegalArgumentException("Listener, worker, journal and delivery settings require a server restart");
                return new Reload(candidate, compileActions(candidate));
            } catch (Exception e) { throw new CompletionException(e); }
        }, io).whenComplete((candidate, error) -> {
            if (stopping) return;
            scheduler.onMainThread(() -> {
                try {
                    if (error != null) throw new CompletionException(error);
                    applyReload(candidate);
                    reply.accept(() -> sender.sendMessage("Actions, keys, HTTP policy and event routes reloaded."));
                } catch (RuntimeException e) {
                    reply.accept(() -> sender.sendMessage("Reload rejected. Check config version, keys, IP rules, schemas and restart-only settings. Active configuration retained."));
                } finally { reloading.set(false); }
            });
        });
    }
    private void applyReload(Reload reload) {
        PluginSettings candidate = reload.settings();
        Listener replacement = registerEvents(candidate);
        try { actions.replaceConfigured(reload.actions()); }
        catch (RuntimeException e) { HandlerList.unregisterAll(replacement); throw e; }
        if (eventListener != null) HandlerList.unregisterAll(eventListener);
        eventListener = replacement; webhooks.routes(candidate.routes()); gateway.configure(candidate.security(), candidate.httpLimits());
        actions.httpCallers(gateway::resolveCaller);
        settings = candidate;
    }

    private Listener registerEvents(PluginSettings candidate) {
        var regionReads = scheduler.isRegionThreaded() ? new EventBridge.RegionReads(scheduler::owns, scheduler::owns) : null;
        return EventBridge.register(this, webhooks, candidate.bindings(), regionReads);
    }

    @Override public void onDisable() {
        if (stopping) return;
        stopping = true;
        if (actions != null) actions.stopAccepting();
        Bukkit.getServicesManager().unregisterAll(this);
        if (eventListener != null) HandlerList.unregisterAll(eventListener);
        io.execute(() -> {
            // Close ingress before releasing the journal lock, even if another resource fails to close.
            try (ActionService journal = actions; WebhookDispatcher delivery = webhooks; HttpGateway ingress = gateway) {
            } catch (Exception e) { getLogger().severe("Operation journal could not be closed cleanly; check storage before restart"); }
        });
        io.shutdown();
    }
    @EventHandler(priority = EventPriority.MONITOR) public void onJoin(PlayerJoinEvent event) {
        scheduler.joined(event.getPlayer(), actions);
        if (!event.getPlayer().hasPlayedBefore()) Bukkit.getPluginManager().callEvent(new PlayerFirstJoinEvent(event.getPlayer()));
    }
    @EventHandler(priority = EventPriority.MONITOR) public void onQuit(PlayerQuitEvent event) {
        scheduler.quit(event.getPlayer(), actions);
    }
    private boolean allowed(CommandSender sender, String permission) { return sender.hasPermission("webconnector.admin") || sender.hasPermission(permission); }
    @Override public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        String sub = args.length == 0 ? "status" : args[0].toLowerCase(Locale.ROOT);
        String permission = switch (sub) {
            case "reload" -> "webconnector.reload";
            case "test" -> "webconnector.execute";
            case "diagnostics" -> "webconnector.diagnostics";
            case "deferred" -> deferredPermission(args.length > 1 ? args[1].toLowerCase(Locale.ROOT) : "");
            default -> "webconnector.status";
        };
        if (!allowed(sender, permission)) { sender.sendMessage("You do not have permission to use this command."); return true; }
        if (!actions.healthy() || !actions.playerDirectoryReady()) {
            sender.sendMessage(actions.healthy() ? "WebConnector is recovering its journal." : "WebConnector is unavailable. Check the server log.");
            return true;
        }
        try {
            switch (sub) {
                case "status" -> sender.sendMessage("WebConnector " + getDescription().getVersion() + " | server " + settings.serverId() + " | HTTP port " + gateway.port() + " | actions " + actions.getActions().size() + " | healthy " + actions.healthy());
                case "reload" -> reloadConnector(sender);
                case "actions" -> sender.sendMessage("Actions: " + String.join(", ", actions.getActions().stream().map(ActionDefinition::name).toList()));
                case "action" -> {
                    if (args.length < 2) throw new IllegalArgumentException("Usage: /webconnector action <name>");
                    ActionDefinition a = actions.getAction(args[1]).orElseThrow(() -> new IllegalArgumentException("Unknown action"));
                    sender.sendMessage(a.name() + ": " + a.description() + " | HTTP=" + a.exposeHttp() + " dangerous=" + a.dangerous() + " parameters=" + a.parameters().keySet());
                }
                case "operations" -> {
                    if (args.length > 1) sender.sendMessage(actions.getOperation(UUID.fromString(args[1])).map(o -> o.id() + " " + o.action() + " " + o.state() + " request=" + o.requestId()).orElse("Operation not found"));
                    else actions.getOperations().stream().sorted(Comparator.comparing(OperationStatus::createdAt).reversed()).limit(10).forEach(o -> sender.sendMessage(o.id() + " " + o.action() + " " + o.state()));
                }
                case "test" -> {
                    if (args.length < 2) throw new IllegalArgumentException("Usage: /webconnector test <action> [JSON] [--key=<id>]. This executes the action.");
                    ActionDefinition a = actions.getAction(args[1]).orElseThrow(() -> new IllegalArgumentException("Unknown action"));
                    String key = args[args.length - 1].startsWith("--key=") ? args[args.length - 1].substring(6) : null;
                    int end = key == null ? args.length : args.length - 1;
                    Map<String, Object> payload = Json.object(end > 2 ? String.join(" ", Arrays.copyOfRange(args, 2, end)) : "{}");
                    boolean console = sender instanceof ConsoleCommandSender;
                    Set<String> permissions = a.permission().isEmpty() || sender.hasPermission(a.permission()) ? Set.of(a.permission()) : Set.of();
                    Caller caller = new Caller("command:" + (console ? "CONSOLE" : sender instanceof org.bukkit.entity.Player p ? p.getUniqueId() : sender.getName()), Set.of(a.name()), console ? Set.of("*") : permissions,
                            console || sender.hasPermission("webconnector.dangerous"), false);
                    reply(sender, actions.submitAsync(a.name(), payload, caller, key), submission ->
                            sender.sendMessage("Operation " + submission.operationId() + " submitted. Use /webconnector operations " + submission.operationId()));
                }
                case "deferred" -> deferredCommand(sender, args);
                case "events" -> { sender.sendMessage("Event routes: " + String.join(", ", webhooks.routes().stream().map(WebhookDispatcher.Route::name).toList())); sender.sendMessage("Delivery: " + webhooks.statistics()); }
                case "diagnostics" -> {
                    sender.sendMessage("Server=" + settings.serverId() + " | Java " + System.getProperty("java.version") + " | Bukkit " + Bukkit.getBukkitVersion());
                    sender.sendMessage("Service=" + actions.healthy() + " | journal records=" + actions.getOperations().size() + " | webhooks=" + webhooks.statistics());
                    sender.sendMessage("HTTP=" + gateway.statistics());
                    sender.sendMessage("Deferred=" + actions.deferredStatistics());
                }
                default -> sender.sendMessage("Usage: /webconnector <status|reload|actions|action|operations|test|deferred|events|diagnostics>");
            }
        } catch (ActionException e) { sender.sendMessage(e.code() + ": " + e.getMessage()); }
        catch (IllegalArgumentException e) { sender.sendMessage(sub.equals("reload") ? "Reload rejected. Check config version, keys, schemas and restart-only settings; active configuration retained." : e instanceof java.util.regex.PatternSyntaxException ? "Invalid validation pattern" : e.getMessage()); }
        catch (Exception e) { sender.sendMessage("Configuration reload failed; the active configuration is retained. Check the file and documentation."); }
        return true;
    }
    private static String deferredPermission(String sub) {
        return switch (sub) {
            case "cancel" -> "webconnector.deferred.cancel";
            case "reconcile" -> "webconnector.deferred.reconcile";
            default -> "webconnector.deferred.view";
        };
    }
    private void deferredCommand(CommandSender sender, String[] args) {
        String sub = args.length == 1 ? "" : args[1].toLowerCase(Locale.ROOT);
        if (sub.isEmpty()) {
            var pending = actions.getPendingOperations(null);
            sender.sendMessage("Deferred operations: " + pending.size() + " pending, "
                    + pending.stream().filter(o -> o.state() == OperationStatus.State.WAITING_FIRST_JOIN).count() + " waiting for first join, "
                    + pending.stream().filter(o -> o.state() == OperationStatus.State.WAITING_PLAYER).count() + " waiting for a returning player");
            return;
        }
        if (sub.equals("list")) {
            String player = null;
            int page = 1;
            for (int i = 2; i < args.length; i++) {
                if (args[i].startsWith("--page=")) page = Integer.parseInt(args[i].substring(7));
                else if (player == null) player = args[i];
                else throw new IllegalArgumentException("Usage: /webconnector deferred list [player|uuid] [--page=N]");
            }
            if (page < 1) throw new IllegalArgumentException("Page must be a positive number");
            String filter = player;
            var pending = actions.getPendingOperations(null).stream().filter(o -> filter == null || actions.deferredDetails(o.id())
                            .filter(d -> filter.equalsIgnoreCase(d.playerName()) || filter.equalsIgnoreCase(String.valueOf(d.playerUuid()))).isPresent())
                    .sorted(Comparator.comparing(o -> java.time.Instant.parse(o.createdAt()))).toList();
            int pages = Math.max(1, (pending.size() + 9) / 10);
            if (page > pages) throw new IllegalArgumentException("Page is outside the result range (1–" + pages + ")");
            sender.sendMessage("Deferred operations, page " + page + " of " + pages);
            pending.stream().skip((page - 1L) * 10).limit(10).forEach(o -> sender.sendMessage(o.id() + " " + o.action() + " " + o.state()));
            return;
        }
        if (!Set.of("info", "cancel", "reconcile").contains(sub) || args.length != 3) {
            throw new IllegalArgumentException("Usage: /webconnector deferred <info|cancel|reconcile> <operation_id>");
        }
        UUID id = UUID.fromString(args[2]);
        OperationStore.Deferred data = actions.deferredDetails(id).orElseThrow(() -> new IllegalArgumentException("Deferred operation not found"));
        if (sub.equals("info")) {
            OperationStatus operation = actions.getOperation(id).orElseThrow();
            sender.sendMessage(id + " " + operation.action() + " " + operation.state() + " | player=" + data.playerName() + " | UUID=" + data.playerUuid());
            sender.sendMessage("Created=" + operation.createdAt() + " | updated=" + operation.updatedAt() + " | expires=" + operation.expiresAt());
            if (operation.waitingReason() != null) sender.sendMessage("Waiting reason=" + operation.waitingReason());
            if (operation.result() != null) sender.sendMessage("Result=" + operation.result().code());
        } else {
            var outcome = sub.equals("cancel") ? actions.cancelOperation(id, null) : actions.reconcile(id);
            reply(sender, outcome, operation -> sender.sendMessage("Operation " + id + " " + operation.state()));
        }
    }
    private <T> void reply(CommandSender sender, CompletableFuture<T> result, Consumer<T> respond) {
        Consumer<Runnable> reply = scheduler.replyTo(sender);
        result.whenComplete((value, error) -> {
            if (stopping) return;
            reply.accept(() -> {
                if (error == null) respond.accept(value);
                else if (error.getCause() instanceof ActionException rejection) sender.sendMessage(rejection.code() + ": " + rejection.getMessage());
                else sender.sendMessage("WebConnector could not complete the request.");
            });
        });
    }
    @Override public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1 && "deferred".startsWith(args[0])) {
            List<String> candidates = new ArrayList<>();
            if (allowed(sender, "webconnector.status")) candidates.addAll(List.of("status", "reload", "actions", "action", "operations", "test", "events", "diagnostics"));
            if (List.of("", "cancel", "reconcile").stream().anyMatch(s -> allowed(sender, deferredPermission(s)))) candidates.add("deferred");
            return candidates.stream().filter(s -> s.startsWith(args[0])).toList();
        }
        if (args.length >= 2 && args[0].equalsIgnoreCase("deferred")) {
            if (args.length == 2) return List.of("list", "info", "cancel", "reconcile").stream().filter(s -> allowed(sender, deferredPermission(s)) && s.startsWith(args[1])).toList();
            if (args.length == 3 && allowed(sender, deferredPermission(args[1]))) {
                if (args[1].equals("list")) return scheduler.onlineNames().stream().filter(s -> s.startsWith(args[2])).toList();
                return actions.getPendingOperations(null).stream().map(o -> o.id().toString()).filter(s -> s.startsWith(args[2])).limit(30).toList();
            }
        }
        if (!allowed(sender, "webconnector.status")) return List.of();
        if (args.length == 1) return List.of("status", "reload", "actions", "action", "operations", "test", "events", "diagnostics").stream().filter(s -> s.startsWith(args[0])).toList();
        if (args.length == 2 && Set.of("action", "test").contains(args[0])) return actions.getActions().stream().map(ActionDefinition::name).filter(s -> s.startsWith(args[1])).toList();
        return List.of();
    }
}
