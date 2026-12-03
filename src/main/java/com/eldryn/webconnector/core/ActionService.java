package com.eldryn.webconnector.core;

import com.eldryn.webconnector.api.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.*;
import java.util.logging.Logger;
import org.bukkit.World;
import org.bukkit.entity.Player;
import static com.eldryn.webconnector.api.OperationStatus.State.*;

/** All transports enter here; validation, policy, journaling and scheduling are shared. */
public final class ActionService implements WebConnectorAPI, AutoCloseable {
    public interface Scheduler {
        /** Global work, including console dispatch. */
        void onMainThread(Runnable task);
        /** True on any game thread, including a Folia region thread. */
        boolean isMainThread();
        default void onPlayerThread(UUID id, Consumer<Player> task, Runnable unavailable) { onMainThread(() -> task.accept(null)); }
        default void onRegionThread(World world, int chunkX, int chunkZ, Runnable task) { onMainThread(task); }
        default boolean isRegionThreaded() { return false; }
        default CompletableFuture<Caller> revalidateLocalCaller(Caller caller, ActionDefinition definition) { return CompletableFuture.completedFuture(caller); }
    }
    public record DeferredSettings(boolean enabled, int maxGlobal, int maxPerPlayer, int expirationIntervalSeconds, int maxPerTick) {
        public static DeferredSettings defaults() { return new DeferredSettings(true, 10000, 100, 60, 5); }
    }
    private enum Gate { OPEN, EXECUTING, STOPPED }
    private record Activation(ActionDefinition definition, ActionContext context, OperationStore.Deferred data,
                              AtomicReference<Gate> gate) { }
    private record Availability(PlayerState player, OperationStatus.State waiting, String error) { }
    private record Registered(ActionDefinition definition, String fingerprint) { }
    private volatile Map<String, Registered> actions = Map.of();
    private final Set<String> configuredNames = new HashSet<>();
    private final Map<UUID, CompletableFuture<ActionResult>> futures = new HashMap<>();
    private final Map<UUID, Activation> active = new ConcurrentHashMap<>();
    private final Map<UUID, ScheduledFuture<?>> deadlines = new HashMap<>();
    private final Set<CompletableFuture<Void>> regionTasks = ConcurrentHashMap.newKeySet();
    private final CompletableFuture<Void> initialized = new CompletableFuture<>();
    private final DeferredQueue deferred = new DeferredQueue();
    private final PlayerDirectory players;
    private DeferredSettings deferredSettings;
    private String serverId;
    private final AtomicBoolean tickScheduled = new AtomicBoolean();
    private final LongAdder joinLookups = new LongAdder();
    private final LongAccumulator maxJoinLookupNanos = new LongAccumulator(Long::max, 0);
    private volatile long tick, nextDispatch = Long.MAX_VALUE;
    private volatile boolean playerDirectoryReady;
    private volatile BiFunction<String, String, Caller> currentHttpCaller = (name, address) -> null;
    private final List<Consumer<OperationStatus>> listeners = new CopyOnWriteArrayList<>();
    private int maxPending;
    private volatile OperationStore store;
    private final Scheduler scheduler;
    private ThreadPoolExecutor workers;
    private final ScheduledThreadPoolExecutor timer;
    private final RateLimiter limiter = new RateLimiter(20000);
    private final Logger logger;
    private volatile int keyLimit = 60;
    private int actionLimit;
    private final BiConsumer<String, Map<String, Object>> publisher;
    private UUID dangerousOwner;
    private volatile boolean stopping, closed, storageFailed;
    public ActionService(OperationStore store, Scheduler scheduler, int workers, int queue, int keyLimit, int actionLimit,
                         Logger logger, BiConsumer<String, Map<String, Object>> publisher) {
        this(store, scheduler, workers, queue, keyLimit, actionLimit, logger, publisher,
                new PlayerDirectory(), DeferredSettings.defaults(), null);
        playerDirectoryReady = true;
    }
    public ActionService(OperationStore store, Scheduler scheduler, int workers, int queue, int keyLimit, int actionLimit,
                         Logger logger, BiConsumer<String, Map<String, Object>> publisher, PlayerDirectory players,
                         DeferredSettings deferredSettings, String serverId) {
        this(scheduler, logger, publisher, players);
        attachStore(store, workers, queue, keyLimit, actionLimit, deferredSettings, serverId);
        initialized.complete(null);
    }

    public ActionService(Scheduler scheduler, Logger logger, BiConsumer<String, Map<String, Object>> publisher, PlayerDirectory players) {
        this.scheduler = scheduler;
        this.logger = logger;
        this.publisher = publisher;
        this.players = players;
        timer = new ScheduledThreadPoolExecutor(1, factory("deadlines")); timer.setRemoveOnCancelPolicy(true);
        timer.setExecuteExistingDelayedTasksAfterShutdownPolicy(false);
    }

    /** Called on the bootstrap I/O executor. Publish the journal only after rebuilding its pending index. */
    private synchronized void attachStore(OperationStore store, int workers, int queue, int keyLimit, int actionLimit,
                                          DeferredSettings deferredSettings, String serverId) {
        this.keyLimit = keyLimit;
        this.actionLimit = actionLimit;
        this.deferredSettings = deferredSettings;
        this.serverId = serverId;
        this.maxPending = workers + queue;
        for (OperationStatus operation : store.all()) {
            if (operation.terminal()) continue;
            OperationStore.Deferred data = store.entry(operation.id()).orElseThrow().deferred();
            deferred.add(operation, DeferredQueue.key(data));
        }
        this.workers = new ThreadPoolExecutor(workers, workers, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(queue), factory("actions"));
        this.store = store;
        timer.scheduleWithFixedDelay(this::expireWaiting, deferredSettings.expirationIntervalSeconds(),
                deferredSettings.expirationIntervalSeconds(), TimeUnit.SECONDS);
    }

    public void recover(OperationStore store, int workers, int queue, int keyLimit, int actionLimit,
                        DeferredSettings settings, String serverId) throws IOException {
        if (stopping) { store.close(); return; }
        try { attachStore(store, workers, queue, keyLimit, actionLimit, settings, serverId); }
        catch (RuntimeException e) {
            if (this.store != store) try { store.close(); } catch (IOException close) { e.addSuppressed(close); }
            throw e;
        }
    }

    public void startupFailed(Throwable failure) {
        storageFailed = true;
        initialized.completeExceptionally(failure);
    }
    public static ThreadFactory factory(String name) {
        return r -> { Thread t = new Thread(r, "WebConnector-" + name); t.setDaemon(true); return t; };
    }
    @Override public Optional<ActionDefinition> getAction(String name) { return Optional.ofNullable(actions.get(name)).map(Registered::definition); }
    @Override public Collection<ActionDefinition> getActions() { return actions.values().stream().map(Registered::definition).sorted(Comparator.comparing(ActionDefinition::name)).toList(); }
    @Override public void registerAction(ActionDefinition action) {
        Registered registration = register(action);
        synchronized (configuredNames) {
            if (actions.containsKey(action.name())) throw new IllegalArgumentException("Action is already registered: " + action.name());
            Map<String, Registered> updated = new HashMap<>(actions);
            updated.put(action.name(), registration);
            actions = Map.copyOf(updated);
        }
    }
    @Override public boolean unregisterAction(String name) {
        synchronized (configuredNames) {
            if (configuredNames.contains(name) || !actions.containsKey(name)) return false;
            Map<String, Registered> updated = new HashMap<>(actions);
            updated.remove(name);
            actions = Map.copyOf(updated);
            return true;
        }
    }
    public void replaceConfigured(Collection<ActionDefinition> definitions) {
        Map<String, Registered> replacements = new LinkedHashMap<>();
        definitions.forEach(action -> replacements.put(action.name(), register(action)));
        synchronized (configuredNames) {
            for (String name : replacements.keySet()) if (actions.containsKey(name) && !configuredNames.contains(name))
                throw new IllegalArgumentException("Configured action conflicts with Java action: " + name);
            Map<String, Registered> updated = new HashMap<>(actions);
            configuredNames.forEach(updated::remove);
            updated.putAll(replacements);
            configuredNames.clear();
            configuredNames.addAll(replacements.keySet());
            actions = Map.copyOf(updated);
        }
    }
    private static Registered register(ActionDefinition action) {
        if (action.execution() == null) return new Registered(action, null);
        List<Object> parameters = new ArrayList<>();
        new TreeMap<>(action.parameters()).forEach((name, p) -> parameters.add(Arrays.asList(name, p.type(), p.required(),
                p.maxLength(), p.minimum(), p.maximum(), new TreeSet<>(p.allowed()), p.regex())));
        return new Registered(action, hash(Json.GSON.toJson(List.of(parameters, new TreeMap<>(action.aliases()),
                action.execution(), action.executionRevision(), action.permission(), action.timeout().toString(),
                action.dangerous(), action.exposeHttp(), action.mainThread(), action.requireIdempotency()))));
    }
    @Override public Submission submit(String action, Map<String, Object> payload, Caller caller, String idempotencyKey) {
        return submit(action, payload, caller, idempotencyKey, UUID.randomUUID());
    }
    public Submission submit(String action, Map<String, Object> payload, Caller caller, String key, UUID requestId) {
        if (scheduler.isMainThread()) throw new IllegalStateException("Use submitAsync on game threads");
        return submit(action, payload, caller, key, requestId, null, false);
    }
    public synchronized Submission submit(String action, Map<String, Object> payload, Caller caller, String key, UUID requestId,
                                          String clientAddress, boolean httpLimitsApplied) {
        requireReady();
        if (key != null && !key.matches("[A-Za-z0-9._:-]{1,128}")) throw error(400, "invalid_idempotency_key", "Invalid Idempotency-Key");
        String identity = key == null ? null : hash(caller.name() + "\n" + key);
        OperationStore.Entry prior = identity == null ? null : store.byIdentity(identity).orElse(null);
        if (prior != null && prior.deferred() != null && prior.operation().action().equals(action)) {
            if (!canAccess(caller, prior.operation())) throw error(403, "forbidden", "Caller is not permitted to access this operation");
            applyLegacyLimits(action, caller, httpLimitsApplied);
            String fingerprint;
            try { fingerprint = payloadFingerprint(action, validate(payload, prior.deferred().schema(), prior.deferred().aliases())); }
            catch (ActionException invalidPayload) { throw conflict(); }
            return replay(prior, fingerprint);
        }
        Registered registration = authorizedAction(action, caller);
        ActionDefinition definition = registration.definition();
        applyLegacyLimits(action, caller, httpLimitsApplied);
        Map<String, Object> validated = validate(payload, definition.parameters(), definition.aliases());
        if (definition.requireIdempotency() && key == null) throw error(400, "idempotency_required", "Idempotency-Key is required");
        String fingerprint = payloadFingerprint(action, validated);
        if (prior != null) return replay(prior, fingerprint);
        Instant now = Instant.now();
        if (definition.dangerous() && dangerousOwner != null) throw error(409, "dangerous_action_running", "Another dangerous action is active");
        ExecutionPolicy policy = definition.execution();
        OperationStore.Deferred data = null;
        OperationStatus.State initial = QUEUED;
        String expires = null;
        if (policy != null) {
            if (!playerDirectoryReady) throw error(503, "player_directory_unavailable", "Local player history is still loading");
            String value = (String) validated.get(policy.playerParameter());
            boolean uuidParameter = definition.parameters().get(policy.playerParameter()).type() == Parameter.Type.UUID;
            String name = uuidParameter ? null : value;
            UUID uuid = uuidParameter ? UUID.fromString(value) : null;
            data = new OperationStore.Deferred(Json.canonical(validated), name, uuid, uuidParameter,
                    policy, registration.fingerprint(), caller, clientAddress, definition.parameters(), definition.aliases(), definition.permission());
            Availability availability = availability(data);
            if (availability.error() != null) throw playerError(availability.error());
            if (availability.player().uuid() != null) data = data.withPlayer(availability.player().uuid());
            if (availability.waiting() != null) {
                if (!deferredSettings.enabled()) throw error(409, "action_unavailable", "Deferred actions are disabled");
                initial = availability.waiting();
            }
            String playerKey = DeferredQueue.key(data);
            if (deferred.size(playerKey) >= deferredSettings.maxPerPlayer()) throw error(429, "player_pending_limit", "This player's deferred queue is full");
            if (deferred.size() >= deferredSettings.maxGlobal()) throw error(429, "deferred_queue_full", "The deferred queue is full");
            if (initial.waiting() && policy.deferExpirationSeconds() > 0) expires = now.plusSeconds(policy.deferExpirationSeconds()).toString();
        } else if (!hasActiveCapacity()) throw error(429, "queue_full", "Action queue is full");
        UUID id = UUID.randomUUID();
        String timestamp = now.toString();
        OperationStatus operation = new OperationStatus(id, action, timestamp, null, initial, null, caller.name(), requestId,
                timestamp, waitingReason(initial), expires, serverId);
        try { store.reserve(new OperationStore.Entry(operation, identity, fingerprint, data)); }
        catch (IOException e) { storageFailed = true; throw error(500, "storage_error", "Unable to reserve operation"); }
        CompletableFuture<ActionResult> future = new CompletableFuture<>(); futures.put(id, future);
        notifyChange(operation, data);
        if (data != null) {
            String playerKey = DeferredQueue.key(data);
            deferred.add(operation, playerKey);
            if (id.equals(deferred.first(playerKey))) refresh(playerKey);
        } else activate(definition, operation, validated, caller, null);
        return new Submission(id, requestId, false, future.copy());
    }

    public void authorizeHttpAction(String action, Caller caller, String key) {
        requireReady();
        if (key != null && !key.matches("[A-Za-z0-9._:-]{1,128}")) throw error(400, "invalid_idempotency_key", "Invalid Idempotency-Key");
        OperationStore.Entry prior = key == null ? null : store.byIdentity(hash(caller.name() + "\n" + key)).orElse(null);
        if (prior != null && prior.deferred() != null && prior.operation().action().equals(action)) {
            if (!canAccess(caller, prior.operation())) throw error(403, "forbidden", "Caller is not permitted to access this operation");
        } else authorizedAction(action, caller);
    }

    public void requireReady() {
        if (!healthy()) throw error(503, "unavailable", "Action service is unavailable");
        if (!initialized.isDone()) throw error(503, "starting", "Operation journal is still recovering");
    }

    private Registered authorizedAction(String action, Caller caller) {
        Registered registration = actions.get(action);
        if (registration == null || caller.http() && !registration.definition().exposeHttp()) throw error(404, "not_found", "Action not found");
        if (!permitted(caller, registration.definition())) throw error(403, "forbidden", "Caller is not permitted to execute this action");
        return registration;
    }

    private void applyLegacyLimits(String action, Caller caller, boolean httpLimitsApplied) {
        if (!httpLimitsApplied && (!limiter.acquire("key:" + caller.name(), keyLimit) || !limiter.acquire("action:" + action, actionLimit))) {
            throw new ActionException(429, "rate_limited", "Action rate limit exceeded", limiter.retryAfterSeconds());
        }
    }

    private static Map<String, Object> validate(Map<String, Object> payload, Map<String, Parameter> parameters, Map<String, String> aliases) {
        if (payload == null || payload.size() > 256) throw error(400, "invalid_payload", "Invalid payload");
        Map<String, Object> input = new LinkedHashMap<>(payload), validated = new LinkedHashMap<>();
        for (var alias : aliases.entrySet()) if (input.containsKey(alias.getKey())) {
            if (input.containsKey(alias.getValue())) throw error(400, "invalid_payload", "Both an alias and its canonical parameter were supplied");
            input.put(alias.getValue(), input.remove(alias.getKey()));
        }
        if (!parameters.keySet().containsAll(input.keySet())) throw error(400, "invalid_payload", "Payload contains unknown parameters");
        for (var entry : parameters.entrySet()) {
            try {
                Object value = entry.getValue().validate(input.get(entry.getKey()));
                if (value != null) validated.put(entry.getKey(), value);
            } catch (IllegalArgumentException e) { throw error(400, "invalid_payload", "Invalid parameter: " + entry.getKey()); }
        }
        return validated;
    }

    private static String payloadFingerprint(String action, Map<String, Object> validated) { return hash(action + "\n" + Json.canonical(validated)); }
    private static ActionException conflict() { return error(409, "idempotency_conflict", "This key was used with a different action or payload"); }
    private Submission replay(OperationStore.Entry entry, String fingerprint) {
        if (!fingerprint.equals(entry.fingerprint())) throw conflict();
        OperationStatus o = entry.operation();
        CompletableFuture<ActionResult> completion = o.terminal() ? CompletableFuture.completedFuture(o.result())
                : futures.computeIfAbsent(o.id(), ignored -> new CompletableFuture<>());
        return new Submission(o.id(), o.requestId(), true, completion.copy());
    }

    private boolean hasActiveCapacity() { return active.size() < maxPending && workers.getQueue().remainingCapacity() > 0; }

    private void activate(ActionDefinition definition, OperationStatus operation, Map<String, Object> payload,
                          Caller caller, OperationStore.Deferred data) {
        UUID id = operation.id();
        if (definition.dangerous()) dangerousOwner = id;
        ActionContext context = new ActionContext(operation.action(), payload, caller, operation.requestId(), id, Instant.now().plus(definition.timeout()));
        Activation activation = new Activation(definition, context, data, new AtomicReference<>(Gate.OPEN));
        active.put(id, activation);
        deadlines.put(id, timer.schedule(() -> timeout(activation), definition.timeout().toMillis(), TimeUnit.MILLISECONDS));
        try {
            workers.execute(() -> scheduleEffects(activation));
        } catch (RejectedExecutionException e) {
            endActivation(activation, ActionResult.failure("queue_full", "Action queue is full"));
        }
    }

    private void scheduleEffects(Activation activation) {
        if (!claim(activation)) return;
        Caller caller = activation.context().caller();
        try {
            if (activation.data() != null && !caller.http() && caller.name().startsWith("command:")) {
                scheduler.revalidateLocalCaller(caller, activation.definition()).whenComplete((authorized, failure) -> {
                    // This completion may be on the caller's region. Hand off only the immutable permission snapshot.
                    try {
                        if (failure != null) schedulingFailed(activation);
                        else if (activation.definition().mainThread()) routeEffects(activation, authorized);
                        else workers.execute(() -> runEffects(activation, authorized, null));
                    } catch (RuntimeException e) { schedulingFailed(activation); }
                });
            } else routeEffects(activation, caller);
        } catch (RuntimeException e) { schedulingFailed(activation); }
    }

    private void routeEffects(Activation activation, Caller caller) {
        if (stopping || activation.gate().get() != Gate.OPEN) return;
        OperationStore.Deferred data = activation.data();
        if (activation.definition().playerThread()) {
            scheduler.onPlayerThread(data.playerUuid(), player -> runEffects(activation, caller, player), () -> retired(activation));
        } else if (activation.definition().mainThread()) {
            Runnable global = () -> runEffects(activation, caller, null);
            if (scheduler.isRegionThreaded() && data != null && data.policy().requireOnline()
                    && data.policy().onOffline() != ExecutionPolicy.OnUnavailable.EXECUTE) {
                scheduler.onPlayerThread(data.playerUuid(), player -> {
                    try { scheduler.onMainThread(global); }
                    catch (RuntimeException e) { schedulingFailed(activation); }
                }, () -> retired(activation));
            } else scheduler.onMainThread(global);
        } else runEffects(activation, caller, null);
    }

    private void retired(Activation activation) {
        if (activation.gate().compareAndSet(Gate.OPEN, Gate.STOPPED)) {
            control(() -> releaseClaim(activation, availability(activation.data())));
        }
    }

    private void schedulingFailed(Activation activation) {
        control(() -> endActivation(activation, ActionResult.failure("scheduler_unavailable", "Server scheduler is unavailable")));
    }
    private synchronized boolean claim(Activation activation) {
        UUID id = activation.context().operationId();
        if (stopping || active.get(id) != activation || activation.gate().get() != Gate.OPEN) return false;
        if (storageFailed) {
            endActivation(activation, ActionResult.failure("storage_error", "Operation storage is unavailable"));
            return false;
        }
        if (!Instant.now().isBefore(activation.context().deadline())) { timeout(activation); return false; }
        OperationStore.Entry entry = store.entry(id).orElseThrow();
        if (transition(entry, RUNNING, null, entry.deferred())) return true;
        endActivation(activation, ActionResult.failure("storage_error", "Operation could not be claimed"));
        return false;
    }

    /** A durable claim already exists. This callback must not perform journal I/O. */
    private void runEffects(Activation activation, Caller authorized, Player player) {
        if (stopping || activation.gate().get() != Gate.OPEN) return;
        ActionContext context = activation.context();
        OperationStore.Deferred data = activation.data();
        if (!Instant.now().isBefore(context.deadline())) { control(() -> timeout(activation)); return; }
        if (storageFailed) {
            control(() -> endActivation(activation, ActionResult.failure("storage_error", "Operation storage is unavailable")));
            return;
        }
        if (data != null) {
            ActionResult invalid = invalidDefinition(context.action(), data);
            Availability current = availability(data);
            if (invalid != null || current.error() != null) {
                ActionResult failure = invalid != null ? invalid : playerFailure(current.error());
                control(() -> endActivation(activation, failure));
                return;
            }
            if (current.waiting() != null || dueTick(data, current.player()) > tick || (data.playerUuid() == null && current.player().uuid() != null)) {
                if (activation.gate().compareAndSet(Gate.OPEN, Gate.STOPPED)) control(() -> releaseClaim(activation, current));
                return;
            }
            Map<String, Object> payload = new LinkedHashMap<>(context.payload());
            if (!data.uuidParameter() && current.player().name() != null) {
                try { payload.put(data.policy().playerParameter(), activation.definition().parameters().get(data.policy().playerParameter()).validate(current.player().name())); }
                catch (IllegalArgumentException e) {
                    control(() -> endActivation(activation, playerFailure("player_identity_mismatch")));
                    return;
                }
            }
            Caller latest = data.caller().http() ? caller(data) : authorized;
            if (latest == null || !permitted(latest, activation.definition())) {
                control(() -> endActivation(activation, ActionResult.failure("action_unavailable", "Caller no longer has access to this action")));
                return;
            }
            context = new ActionContext(context.action(), payload, latest, context.requestId(), context.operationId(), context.deadline(), current.player(), player);
            synchronized (players) {
                Availability finalCheck = availability(data);
                if (!finalCheck.equals(current) || dueTick(data, finalCheck.player()) > tick) {
                    if (activation.gate().compareAndSet(Gate.OPEN, Gate.STOPPED)) control(() -> releaseClaim(activation, finalCheck));
                    return;
                }
                if (!begin(activation)) return;
            }
        } else if (!begin(activation)) {
            return;
        }
        store.get(context.operationId()).filter(operation -> operation.state() == RUNNING).ifPresent(operation -> notifyChange(operation, data));
        try {
            ActionDefinition.Handler handler = activation.definition().handler();
            if (handler instanceof ActionDefinition.AsyncHandler async) {
                async.executeAsync(context).whenComplete((result, failure) -> completeEffects(activation, result, failure));
            } else completeEffects(activation, handler.execute(context), null);
        } catch (Throwable e) {
            completeEffects(activation, null, e);
            if (e instanceof VirtualMachineError fatal) throw fatal;
        }
    }

    private void completeEffects(Activation activation, ActionResult result, Throwable failure) {
        ActionResult outcome = failure == null && result != null ? result : ActionResult.failure("handler_failed", "Action failed; inspect server state before retrying with a new key");
        control(() -> endActivation(activation, outcome));
    }
    private boolean begin(Activation activation) {
        if (stopping) return false;
        if (storageFailed) {
            control(() -> endActivation(activation, ActionResult.failure("storage_error", "Operation storage is unavailable")));
            return false;
        }
        if (!Instant.now().isBefore(activation.context().deadline())) {
            control(() -> timeout(activation));
            return false;
        }
        return activation.gate().compareAndSet(Gate.OPEN, Gate.EXECUTING);
    }

    private synchronized void timeout(Activation activation) {
        UUID id = activation.context().operationId();
        if (active.get(id) != activation || activation.gate().get() == Gate.STOPPED) return;
        ActionResult result = ActionResult.failure("timeout", "Deadline exceeded; running side effects may finish. Poll or reconcile this operation.");
        if (activation.gate().compareAndSet(Gate.OPEN, Gate.STOPPED)) endActivation(activation, result);
        else if (activation.gate().get() == Gate.EXECUTING) finish(id, result, FAILED);
    }

    private synchronized void endActivation(Activation activation, ActionResult result) {
        UUID id = activation.context().operationId();
        if (active.get(id) != activation) return;
        activation.gate().set(Gate.STOPPED);
        releaseActive(id);
        finish(id, result, result.successful() ? COMPLETED : FAILED);
    }

    private synchronized void releaseClaim(Activation activation, Availability current) {
        UUID id = activation.context().operationId();
        if (active.get(id) != activation) return;
        releaseActive(id);
        OperationStore.Entry entry = store.entry(id).orElseThrow();
        if (entry.operation().terminal()) return;
        if (current.error() != null) {
            finish(id, playerFailure(current.error()), FAILED);
            return;
        }
        if (current.waiting() != null && !deferredSettings.enabled()) {
            finish(id, ActionResult.failure("action_unavailable", "Deferred actions are disabled"), FAILED);
            return;
        }
        transition(entry, current.waiting() == null ? QUEUED : current.waiting(), null, entry.deferred());
        refresh(DeferredQueue.key(entry.deferred()));
    }

    private void releaseActive(UUID id) {
        active.remove(id);
        ScheduledFuture<?> deadline = deadlines.remove(id);
        if (deadline != null) deadline.cancel(false);
        if (id.equals(dangerousOwner)) dangerousOwner = null;
    }

    private void finish(UUID id, ActionResult result, OperationStatus.State state) {
        OperationStore.Entry entry = store.entry(id).orElse(null);
        if (entry == null) {
            String player = deferred.remove(id);
            if (player != null && !closed) control(() -> refreshPlayer(player));
            return;
        }
        if (!entry.operation().terminal() && !transition(entry, state, result, entry.deferred())) {
            result = ActionResult.failure("storage_error", "Outcome could not be persisted; reconcile operation before retrying");
        }
        if (!active.containsKey(id) && entry.deferred() != null) {
            deferred.remove(id);
            nextDispatch = deferred.nextTick();
            if (!closed && !storageFailed) {
                String player = DeferredQueue.key(entry.deferred());
                control(() -> refreshPlayer(player));
            }
        }
        CompletableFuture<ActionResult> future = futures.remove(id);
        ActionResult outcome = result;
        if (future != null) CompletableFuture.runAsync(() -> future.complete(outcome));
    }

    private boolean transition(OperationStore.Entry entry, OperationStatus.State state, ActionResult result, OperationStore.Deferred data) {
        OperationStatus o = entry.operation();
        Instant timestamp = Instant.now();
        String now = timestamp.toString();
        String expires = o.expiresAt();
        if (expires == null && state.waiting() && data.policy().deferExpirationSeconds() > 0) {
            expires = timestamp.plusSeconds(data.policy().deferExpirationSeconds()).toString();
        }
        OperationStatus next = new OperationStatus(o.id(), o.action(), o.createdAt(), state.terminal() ? now : null,
                state, result, o.initiator(), o.requestId(), now, waitingReason(state), expires, o.serverId());
        try { store.update(next, data); }
        catch (IOException e) {
            storageFailed = true;
            logger.severe("Failed to persist operation " + o.id());
            return false;
        }
        if (state != o.state() && state != RUNNING) notifyChange(next, data);
        if (state.terminal()) logger.info("operation=" + o.id() + " request=" + o.requestId() + " action=" + o.action() + " state=" + state);
        return true;
    }

    private void notifyChange(OperationStatus operation, OperationStore.Deferred data) {
        String event = switch (operation.state()) {
            case WAITING_FIRST_JOIN, WAITING_PLAYER -> "operation.deferred";
            case QUEUED -> "operation.ready";
            case COMPLETED -> "operation.completed";
            case FAILED -> "operation.failed";
            case CANCELLED -> "operation.cancelled";
            case EXPIRED -> "operation.expired";
            case RUNNING -> null;
        };
        if (event != null) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("operation_id", operation.id()); body.put("request_id", operation.requestId());
            body.put("action", operation.action()); body.put("state", operation.state());
            if (data != null) {
                body.put("player", data.playerName() == null ? players.resolve(null, data.playerUuid()).name() : data.playerName());
                body.put("player_uuid", data.playerUuid());
            }
            if (operation.result() != null) {
                body.put("result", operation.result()); body.put("confirmation", operation.result().confirmation());
            }
            try { publisher.accept(event, body); }
            catch (RuntimeException e) { logger.warning("Could not publish operation event for " + operation.id()); }
        }
        if (!listeners.isEmpty()) {
            var subscribers = List.copyOf(listeners);
            CompletableFuture.runAsync(() -> {
                for (Consumer<OperationStatus> listener : subscribers) {
                    try { listener.accept(operation); }
                    catch (RuntimeException e) { logger.warning("Operation listener failed for " + operation.id()); }
                }
            });
        }
    }

    private static String waitingReason(OperationStatus.State state) {
        return switch (state) { case WAITING_FIRST_JOIN -> "player_never_joined"; case WAITING_PLAYER -> "player_offline"; default -> null; };
    }

    private static boolean permitted(Caller caller, ActionDefinition definition) {
        return (!caller.http() || definition.exposeHttp()) && caller.permits(definition.name())
                && caller.hasPermission(definition.permission()) && (!definition.dangerous() || caller.allowDangerous());
    }

    private Caller caller(OperationStore.Deferred data) {
        if (!data.caller().http() || data.clientAddress() == null) return data.caller();
        return currentHttpCaller.apply(data.caller().name(), data.clientAddress());
    }

    private ActionResult invalidDefinition(String name, OperationStore.Deferred data) {
        Registered current = actions.get(name);
        Caller caller = caller(data);
        if (current == null || caller == null || !permitted(caller, current.definition())) {
            return ActionResult.failure("action_unavailable", "Action is unavailable to the original caller");
        }
        if (!data.definition().equals(current.fingerprint())) {
            return ActionResult.failure("action_definition_changed", "Action definition changed after submission");
        }
        return null;
    }

    private Availability availability(OperationStore.Deferred data) {
        PlayerState player = players.resolve(data.playerName(), data.playerUuid());
        if (data.playerUuid() != null && data.playerName() != null && player.state() != PlayerState.State.ONLINE) {
            PlayerState matchingName = players.resolve(data.playerName(), null);
            if (matchingName.state() == PlayerState.State.ONLINE && !data.playerUuid().equals(matchingName.uuid())) {
                return new Availability(player, null, "player_identity_mismatch");
            }
        }
        ExecutionPolicy policy = data.policy();
        if (player.state() == PlayerState.State.NEVER_JOINED && policy.requirePlayedBefore()) {
            switch (policy.onUnknownPlayer()) {
                case DEFER: return new Availability(player, WAITING_FIRST_JOIN, null);
                case REJECT: return new Availability(player, null, "player_never_joined");
                case EXECUTE: break;
            }
        }
        if (player.state() != PlayerState.State.ONLINE && policy.requireOnline()) {
            switch (policy.onOffline()) {
                case DEFER: return new Availability(player, WAITING_PLAYER, null);
                case REJECT: return new Availability(player, null, "player_offline");
                case EXECUTE: break;
            }
        }
        return new Availability(player, null, null);
    }

    private static ActionResult playerFailure(String code) {
        return ActionResult.failure(code, switch (code) {
            case "player_offline" -> "Player is offline";
            case "player_never_joined" -> "Player has no confirmed local join history";
            default -> "Player name no longer matches the original UUID";
        });
    }

    private static ActionException playerError(String code) { return error(409, code, playerFailure(code).message()); }

    private long dueTick(OperationStore.Deferred data, PlayerState player) {
        return player.state() == PlayerState.State.ONLINE ? players.joinTick(player.uuid()) + data.policy().joinDelayTicks() : 0L;
    }

    private void refresh(String player) {
        while (!closed && !storageFailed) {
            UUID id = deferred.first(player);
            if (id == null || active.containsKey(id)) break;
            OperationStore.Entry entry = store.entry(id).orElseThrow();
            deferred.unschedule(id);
            if (reconcile(entry)) {
                OperationStore.Entry updated = store.entry(id).orElseThrow();
                if (!DeferredQueue.key(updated.deferred()).equals(player)) break;
                Availability availability = availability(updated.deferred());
                if (availability.waiting() == null && availability.error() == null) deferred.schedule(id, dueTick(updated.deferred(), availability.player()));
            }
            if (id.equals(deferred.first(player))) break;
        }
        nextDispatch = deferred.nextTick();
    }
    private synchronized void refreshPlayer(String player) { refresh(player); }

    private boolean reconcile(OperationStore.Entry entry) {
        OperationStatus operation = entry.operation();
        OperationStore.Deferred data = entry.deferred();
        if (operation.terminal() || active.containsKey(operation.id())) return false;
        if (expired(operation)) { finish(operation.id(), ActionResult.failure("operation_expired", "Player waiting period expired"), EXPIRED); return false; }
        ActionResult invalid = invalidDefinition(operation.action(), data);
        if (invalid != null) { finish(operation.id(), invalid, FAILED); return false; }
        Availability availability = availability(data);
        if (availability.error() != null) { finish(operation.id(), playerFailure(availability.error()), FAILED); return false; }
        if (availability.waiting() != null && !deferredSettings.enabled()) {
            finish(operation.id(), ActionResult.failure("action_unavailable", "Deferred actions are disabled"), FAILED);
            return false;
        }
        OperationStore.Deferred bound = data.playerUuid() == null && availability.player().uuid() != null
                ? data.withPlayer(availability.player().uuid()) : data;
        OperationStatus.State next = availability.waiting() == null ? operation.state() : availability.waiting();
        if (next != operation.state() || bound != data) {
            if (!transition(entry, next, null, bound)) return false;
            if (bound != data) {
                deferred.remove(operation.id());
                deferred.add(operation, DeferredQueue.key(bound));
                String key = DeferredQueue.key(bound);
                control(() -> refreshPlayer(key));
            }
        }
        return true;
    }

    private static boolean expired(OperationStatus operation) {
        return operation.expiresAt() != null && !Instant.now().isBefore(Instant.parse(operation.expiresAt()));
    }

    private synchronized void expireWaiting() {
        if (stopping || storageFailed) return;
        for (String player : deferred.players()) for (UUID id : deferred.operations(player)) {
            OperationStatus operation = store.get(id).orElse(null);
            if (operation != null && !operation.terminal() && !active.containsKey(id) && expired(operation)) {
                finish(id, ActionResult.failure("operation_expired", "Player waiting period expired"), EXPIRED);
            }
        }
    }

    private synchronized void refreshAll() {
        if (stopping || storageFailed || !playerDirectoryReady) return;
        for (String player : deferred.players()) for (UUID id : deferred.operations(player)) {
            store.entry(id).ifPresent(this::reconcile);
        }
        deferred.players().forEach(this::refresh);
    }

    public CompletableFuture<Void> startDeferred(Runnable loadHistory) {
        return CompletableFuture.runAsync(() -> {
            if (stopping) return;
            loadHistory.run();
            if (stopping) return;
            playerDirectoryReady = true;
            refreshAll();
            if (storageFailed) throw error(503, "storage_error", "The recovered journal could not be updated");
            if (!stopping) CompletableFuture.runAsync(() -> initialized.complete(null));
        }, timer).whenComplete((ignored, failure) -> {
            if (failure != null && !stopping) startupFailed(failure);
        });
    }

    public void httpCallers(BiFunction<String, String, Caller> policy) {
        currentHttpCaller = Objects.requireNonNull(policy);
        if (playerDirectoryReady) control(this::refreshAll);
    }

    public void playerJoined(UUID id, String name) {
        players.joined(id, name, tick);
        if (playerDirectoryReady) control(() -> playerChanged(id, name, true));
    }

    public void playerQuit(UUID id, String name) {
        players.quit(id, name);
        if (playerDirectoryReady) control(() -> playerChanged(id, name, false));
    }

    private synchronized void playerChanged(UUID id, String name, boolean joined) {
        if (stopping || storageFailed || !playerDirectoryReady) return;
        String nameKey = DeferredQueue.key(name, null);
        String uuidKey = DeferredQueue.key(null, id);
        long start = System.nanoTime();
        var unresolved = deferred.operations(nameKey);
        boolean hasKnownOperations = deferred.first(uuidKey) != null;
        if (joined) {
            joinLookups.increment();
            maxJoinLookupNanos.accumulate(System.nanoTime() - start);
        }
        for (UUID pending : unresolved) {
            OperationStore.Entry entry = store.entry(pending).orElseThrow();
            if (joined && !active.containsKey(pending) && !entry.operation().terminal() && !expired(entry.operation())) {
                OperationStore.Deferred bound = entry.deferred().withPlayer(id);
                if (!transition(entry, entry.operation().state(), null, bound)) return;
                deferred.remove(pending);
                deferred.add(entry.operation(), uuidKey);
            } else reconcile(entry);
        }
        refresh(nameKey);
        if (hasKnownOperations || !unresolved.isEmpty()) refresh(uuidKey);
    }

    public void tick() {
        if (stopping) return;
        long current = ++tick;
        if (nextDispatch <= current && tickScheduled.compareAndSet(false, true)) {
            control(() -> {
                try { dispatch(current); }
                finally { tickScheduled.set(false); }
            });
        }
    }

    private synchronized void dispatch(long current) {
        if (stopping || storageFailed || !playerDirectoryReady) return;
        for (int count = 0; count < deferredSettings.maxPerTick() && hasActiveCapacity() && !storageFailed; count++) {
            UUID id = deferred.poll(current);
            if (id == null) break;
            OperationStore.Entry entry = store.entry(id).orElseThrow();
            if (!reconcile(entry)) continue;
            entry = store.entry(id).orElseThrow();
            OperationStore.Deferred data = entry.deferred();
            if (!id.equals(deferred.first(DeferredQueue.key(data)))) continue;
            Availability availability = availability(data);
            if (availability.waiting() != null || availability.error() != null || dueTick(data, availability.player()) > current) {
                refresh(DeferredQueue.key(data));
                continue;
            }
            Registered registered = actions.get(entry.operation().action());
            Caller caller = caller(data);
            if (registered == null || caller == null || invalidDefinition(entry.operation().action(), data) != null) {
                refresh(DeferredQueue.key(data));
                continue;
            }
            ActionDefinition definition = registered.definition();
            if (definition.dangerous() && dangerousOwner != null) {
                deferred.schedule(id, current + 1);
                continue;
            }
            Map<String, Object> payload;
            try { payload = validate(Json.object(data.payloadJson()), definition.parameters(), Map.of()); }
            catch (IllegalArgumentException | ActionException e) {
                finish(id, ActionResult.failure("invalid_stored_payload", "Saved parameters do not match the action schema"), FAILED);
                continue;
            }
            if (entry.operation().state() != QUEUED && !transition(entry, QUEUED, null, data)) break;
            activate(definition, entry.operation(), payload, caller, data);
        }
        nextDispatch = deferred.nextTick();
    }

    private void control(Runnable task) {
        if (stopping) return;
        try { timer.execute(task); }
        catch (RejectedExecutionException e) { if (!stopping) throw e; }
    }
    private static ActionException error(int status, String code, String message) { return new ActionException(status, code, message); }
    public static String hash(String value) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8))); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    @Override public ActionResult execute(String action, Map<String, Object> payload) {
        if (scheduler.isMainThread()) throw new IllegalStateException("Use executeAsync on game threads");
        Submission submission = submit(action, payload, Caller.plugin("java"), null);
        if (deferredDetails(submission.operationId()).map(data -> data.policy().canDefer()).orElse(false) && !submission.completion().isDone()) {
            return ActionResult.deferred(submission.operationId());
        }
        return submission.completion().join();
    }
    @Override public CompletableFuture<Submission> submitAsync(String action, Map<String, Object> payload, Caller caller, String key) {
        Map<String, Object> snapshot = payload == null ? null : new LinkedHashMap<>(payload);
        return initialized.thenApplyAsync(ignored -> submit(action, snapshot, caller, key, UUID.randomUUID(), null, false), timer);
    }
    @Override public CompletableFuture<ActionResult> executeAsync(String action, Map<String, Object> payload) {
        return submitAsync(action, payload, Caller.plugin("java"), null).thenCompose(Submission::completion);
    }
    @Override public UUID submit(String action, Map<String, Object> payload) { return submit(action, payload, Caller.plugin("java"), null).operationId(); }
    @Override public CompletableFuture<Void> ready() { return initialized.copy(); }
    @Override public boolean isRegionThreaded() { return scheduler.isRegionThreaded(); }
    @Override public CompletableFuture<Void> runInRegion(World world, int chunkX, int chunkZ, Runnable task) {
        Objects.requireNonNull(world);
        Objects.requireNonNull(task);
        CompletableFuture<Void> result = new CompletableFuture<>();
        regionTasks.add(result);
        result.whenComplete((ignored, failure) -> regionTasks.remove(result));
        if (stopping) result.completeExceptionally(new IllegalStateException("WebConnector is stopping"));
        else try {
            scheduler.onRegionThread(world, chunkX, chunkZ, () -> {
                if (stopping || result.isCancelled()) return;
                try { task.run(); CompletableFuture.runAsync(() -> result.complete(null)); }
                catch (Throwable failure) {
                    CompletableFuture.runAsync(() -> result.completeExceptionally(failure));
                    if (failure instanceof VirtualMachineError fatal) throw fatal;
                }
            });
        } catch (RuntimeException e) { result.completeExceptionally(e); }
        return result;
    }
    @Override public Optional<OperationStatus> getOperation(UUID id) {
        OperationStore journal = store;
        return journal == null ? Optional.empty() : journal.get(id).map(this::visibleStatus);
    }
    private OperationStatus visibleStatus(OperationStatus operation) {
        Activation activation = active.get(operation.id());
        if (operation.state() != RUNNING || activation == null || activation.gate().get() == Gate.EXECUTING) return operation;
        // The journal claims the operation before crossing the scheduler boundary. Effects still have a cancellable gate.
        return new OperationStatus(operation.id(), operation.action(), operation.createdAt(), null, QUEUED, null, operation.initiator(),
                operation.requestId(), operation.updatedAt(), null, operation.expiresAt(), operation.serverId());
    }
    public Optional<OperationStatus> getOperation(UUID id, Caller caller) {
        return getOperation(id).filter(operation -> canAccess(caller, operation));
    }
    private boolean canAccess(Caller caller, OperationStatus operation) {
        if (caller == null) return true;
        if (!caller.permits(operation.action()) || caller.http() && !operation.initiator().equals(caller.name())) return false;
        OperationStore.Deferred data = deferredDetails(operation.id()).orElse(null);
        Registered current = actions.get(operation.action());
        return data == null || caller.hasPermission(data.permission()) && (current == null || permitted(caller, current.definition()));
    }
    @Override public Collection<OperationStatus> getPendingOperations(Caller caller) {
        return getOperations().stream().filter(o -> (o.state().waiting() || o.state() == QUEUED && deferredDetails(o.id()).isPresent()) && canAccess(caller, o)).toList();
    }
    @Override public PlayerState getPlayerState(String name) {
        Parameter.required(Parameter.Type.PLAYER_NAME).validate(name);
        return players.resolve(name, null);
    }
    @Override public PlayerState getPlayerState(UUID id) { return players.resolve(null, Objects.requireNonNull(id)); }
    @Override public Runnable onOperationChanged(Consumer<OperationStatus> listener) {
        listeners.add(Objects.requireNonNull(listener));
        return () -> listeners.remove(listener);
    }
    @Override public CompletableFuture<OperationStatus> cancelOperation(UUID id, Caller caller) {
        return CompletableFuture.supplyAsync(() -> cancel(id, caller), timer);
    }
    public synchronized OperationStatus cancel(UUID id, Caller caller) {
        requireReady();
        OperationStatus previous = getOperation(id, caller).orElseThrow(() -> error(404, "not_found", "Operation not found"));
        if (previous.state() == CANCELLED) return previous;
        Activation activation = active.get(id);
        if (previous.terminal() || (activation != null && !activation.gate().compareAndSet(Gate.OPEN, Gate.STOPPED)
                && activation.gate().get() != Gate.STOPPED)) {
            throw error(409, "operation_not_cancellable", "Operation has already begun or finished");
        }
        releaseActive(id);
        finish(id, ActionResult.failure("cancelled", "Operation cancelled"), CANCELLED);
        if (storageFailed) throw error(500, "storage_error", "Cancellation could not be persisted");
        return getOperation(id).orElseThrow();
    }
    public Optional<OperationStore.Deferred> deferredDetails(UUID id) {
        OperationStore journal = store;
        return journal == null ? Optional.empty() : journal.entry(id).map(OperationStore.Entry::deferred);
    }
    public CompletableFuture<OperationStatus> reconcile(UUID id) {
        return CompletableFuture.supplyAsync(() -> reconcilePending(id), timer);
    }
    private synchronized OperationStatus reconcilePending(UUID id) {
        requireReady();
        OperationStore.Entry entry = store.entry(id).orElseThrow(() -> error(404, "not_found", "Operation not found"));
        if (entry.deferred() == null || !entry.operation().state().waiting()) throw error(409, "operation_not_waiting", "Operation is not waiting for a player");
        if (reconcile(entry)) refresh(DeferredQueue.key(store.entry(id).orElseThrow().deferred()));
        return store.get(id).orElseThrow();
    }
    public void limitRead(Caller caller) {
        if (!limiter.acquire("key:" + caller.name(), keyLimit)) throw new ActionException(429, "rate_limited", "API key rate limit exceeded", limiter.retryAfterSeconds());
    }
    @Override public Collection<OperationStatus> getOperations() {
        OperationStore journal = store;
        return journal == null ? List.of() : journal.all().stream().map(this::visibleStatus).toList();
    }
    @Override public void publishEvent(String type, Map<String, Object> payload) { publisher.accept(type, payload); }
    public boolean healthy() { return !stopping && !storageFailed; }
    public boolean playerDirectoryReady() { return initialized.isDone() && playerDirectoryReady; }
    public void stopAccepting() { stopping = true; }
    public Map<String, Long> deferredStatistics() {
        return Map.of("join_lookups", joinLookups.sum(), "max_join_lookup_nanos", maxJoinLookupNanos.get());
    }
    @Override public synchronized void close() throws IOException {
        if (closed) return;
        stopAccepting();
        closed = true;
        initialized.completeExceptionally(new IllegalStateException("WebConnector is stopping"));
        Set<UUID> stoppedBeforeExecution = new HashSet<>();
        active.forEach((id, activation) -> {
            if (activation.gate().compareAndSet(Gate.OPEN, Gate.STOPPED) || activation.gate().get() == Gate.STOPPED) stoppedBeforeExecution.add(id);
        });
        if (store != null) for (OperationStatus o : store.all()) {
            if (o.terminal()) continue;
            OperationStore.Entry entry = store.entry(o.id()).orElseThrow();
            if (entry.deferred() == null) {
                finish(o.id(), ActionResult.failure("cancelled", "Plugin stopped; running side effects may be partial"), CANCELLED);
            } else if (o.state() == RUNNING && stoppedBeforeExecution.contains(o.id())) {
                transition(entry, QUEUED, null, entry.deferred());
            }
        }
        var outstanding = List.copyOf(futures.values());
        futures.clear();
        CompletableFuture.runAsync(() -> outstanding.forEach(future -> future.complete(ActionResult.failure("plugin_stopped", "Operation is recorded in the journal"))));
        List<CompletableFuture<Void>> regions = List.copyOf(regionTasks);
        CompletableFuture.runAsync(() -> regions.forEach(future -> future.completeExceptionally(new IllegalStateException("WebConnector is stopping"))));
        listeners.clear();
        deadlines.values().forEach(deadline -> deadline.cancel(false));
        deadlines.clear();
        if (workers != null) workers.shutdownNow();
        timer.shutdown();
        if (store != null) store.close();
    }
}
