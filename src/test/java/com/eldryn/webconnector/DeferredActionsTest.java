package com.eldryn.webconnector;

import com.eldryn.webconnector.api.*;
import com.eldryn.webconnector.core.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.*;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import static com.eldryn.webconnector.api.ExecutionPolicy.OnUnavailable.*;
import static com.eldryn.webconnector.api.OperationStatus.State.*;
import static org.junit.jupiter.api.Assertions.*;

@Timeout(20)
class DeferredActionsTest {
    @TempDir Path root;
    private ActionService service;
    private final BlockingQueue<Runnable> main = new LinkedBlockingQueue<>();
    private final BlockingQueue<String> changes = new LinkedBlockingQueue<>();
    private final UUID steve = UUID.randomUUID();

    private void open(ActionService.DeferredSettings settings) throws Exception {
        service = new ActionService(new OperationStore(root.resolve("journal"), 500), new ActionService.Scheduler() {
            public void onMainThread(Runnable task) { main.add(task); }
            public boolean isMainThread() { return false; }
        }, 2, 4, 1000, 1000, CoreTest.logger(), (type, data) -> changes.add(type),
                new PlayerDirectory(), settings, "survival-test");
    }

    private void initialize() throws Exception { service.startDeferred(() -> {}).get(3, TimeUnit.SECONDS); }
    @AfterEach void close() throws Exception { if (service != null) service.close(); }

    private static ExecutionPolicy policy(int expiry, int delay) { return new ExecutionPolicy("player", true, true, DEFER, DEFER, expiry, delay); }
    private ActionDefinition.Builder grant(Parameter.Type type, ExecutionPolicy policy, String revision) {
        return CoreTest.action("grant").parameter("player", Parameter.required(type)).alias("nickname", "player")
                .parameter("amount", Parameter.required(Parameter.Type.INTEGER)).exposeHttp(true).requireIdempotency(true).execution(policy, revision);
    }
    private Submission submit(String name, long amount, String key) { return service.submit("grant", Map.of("player", name, "amount", amount), CoreTest.LOCAL, key); }
    private OperationStatus get(Submission s) { return service.getOperation(s.operationId()).orElseThrow(); }
    private void job() throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(4);
        while (System.nanoTime() < end) {
            service.tick();
            Runnable job = main.poll(10, TimeUnit.MILLISECONDS);
            if (job != null) { job.run(); return; }
        }
        fail("No server-thread callback arrived");
    }
    private static void eventually(BooleanSupplier condition) throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean() && System.nanoTime() < end) Thread.sleep(10);
        assertTrue(condition.getAsBoolean());
    }

    @Test void firstJoinBindsUuidAndDispatchesInFifoOrderAfterRestart() throws Exception {
        open(ActionService.DeferredSettings.defaults());
        List<Long> delivered = new CopyOnWriteArrayList<>();
        ActionDefinition definition = grant(Parameter.Type.PLAYER_NAME, policy(0, 3), "1").handler(context -> {
            assertEquals(steve, context.player().uuid());
            assertEquals("Steve", context.payload().get("player"));
            delivered.add((Long) context.payload().get("amount"));
            return ActionResult.verified();
        }).build();
        service.registerAction(definition);
        initialize();
        Submission first = submit("sTEVE", 1, "one");
        Submission second = submit("Steve", Long.MAX_VALUE, "two");
        assertEquals(WAITING_FIRST_JOIN, get(first).state());
        assertEquals("survival-test", get(first).serverId());
        assertEquals(first.operationId(), submit("sTEVE", 1, "one").operationId());
        assertEquals("idempotency_conflict", CoreTest.reject(409, () -> submit("sTEVE", 2, "one")).code());
        assertNull(main.poll(50, TimeUnit.MILLISECONDS));
        service.close();
        open(ActionService.DeferredSettings.defaults());
        service.playerJoined(steve, "Steve");
        service.registerAction(definition);
        initialize();
        assertEquals(steve, service.deferredDetails(first.operationId()).orElseThrow().playerUuid());
        assertEquals("sTEVE", service.deferredDetails(first.operationId()).orElseThrow().playerName());
        assertEquals(first.operationId(), submit("sTEVE", 1, "one").operationId());
        service.tick(); service.tick();
        assertNull(main.poll(30, TimeUnit.MILLISECONDS));
        job(); job();
        eventually(() -> get(second).terminal());
        assertEquals(List.of(1L, Long.MAX_VALUE), delivered);
        assertEquals("verified_handler", get(first).result().confirmation());
        service.playerJoined(steve, "Steve");
        service.tick();
        assertNull(main.poll(40, TimeUnit.MILLISECONDS));
        assertTrue(changes.containsAll(List.of("operation.deferred", "operation.ready", "operation.completed")));
    }

    @Test void quitBeforeEffectsReturnsToWaitingThenCompletesOnce() throws Exception {
        open(ActionService.DeferredSettings.defaults());
        AtomicInteger calls = new AtomicInteger();
        service.registerAction(grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "1").timeout(Duration.ofMillis(300))
                .handler(context -> { calls.incrementAndGet(); return ActionResult.success(); }).build());
        initialize();
        service.playerJoined(steve, "Steve");
        Submission accepted = submit("Steve", 1, "drop");
        service.tick();
        Runnable beforeQuit = main.poll(250, TimeUnit.MILLISECONDS);
        assertNotNull(beforeQuit);
        service.playerQuit(steve, "Steve");
        beforeQuit.run();
        eventually(() -> get(accepted).state() == WAITING_PLAYER);
        Thread.sleep(350);
        assertFalse(accepted.completion().isDone());
        assertEquals(0, calls.get());
        service.playerJoined(steve, "Steve");
        job();
        assertTrue(CoreTest.await(accepted).successful());
        assertEquals(1, calls.get());
    }

    @Test void expiryCancellationAndBothCapacityLimitsPreserveAcceptedIds() throws Exception {
        open(new ActionService.DeferredSettings(true, 2, 1, 1, 1));
        service.registerAction(grant(Parameter.Type.PLAYER_NAME, policy(1, 0), "1").handler(c -> fail("Unexpected effects")).build());
        initialize();
        Submission first = submit("Steve", 1, "expire");
        assertNotNull(get(first).expiresAt());
        assertEquals("player_pending_limit", CoreTest.reject(429, () -> submit("STEVE", 1, "denied")).code());
        Submission second = submit("Alex", 1, "cancel");
        assertEquals("deferred_queue_full", CoreTest.reject(429, () -> submit("Other", 1, "globally-denied")).code());
        assertEquals(CANCELLED, service.cancelOperation(second.operationId(), CoreTest.LOCAL).get(2, TimeUnit.SECONDS).state());
        assertEquals(CANCELLED, service.cancel(second.operationId(), CoreTest.LOCAL).state());
        eventually(() -> get(first).state() == EXPIRED);
        assertEquals("operation_expired", CoreTest.await(first).code());
        assertEquals(first.operationId(), submit("Steve", 1, "expire").operationId());
        assertEquals(WAITING_FIRST_JOIN, get(submit("STEVE", 1, "denied")).state());
    }

    @Test void boundUuidCannotBeTakenByAnotherPlayerUsingSameNickname() throws Exception {
        open(ActionService.DeferredSettings.defaults());
        service.registerAction(grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "1").handler(c -> fail("Wrong recipient")).build());
        initialize();
        service.playerJoined(steve, "Steve"); service.playerQuit(steve, "Steve");
        Submission submission = submit("Steve", 1, "mismatch");
        assertEquals(WAITING_PLAYER, get(submission).state());
        initialize();
        service.playerJoined(UUID.randomUUID(), "STEVE");
        service.tick();
        // The UUID-specific order stays bound even if a different account claims its old name.
        assertEquals(steve, service.deferredDetails(submission.operationId()).orElseThrow().playerUuid());
        OperationStatus reconciled = service.reconcile(submission.operationId()).get(2, TimeUnit.SECONDS);
        assertEquals(FAILED, reconciled.state());
        assertEquals("player_identity_mismatch", reconciled.result().code());
    }

    @Test void schemaChangeAndRemovedActionRejectOldExecutionButAllowReplay() throws Exception {
        open(ActionService.DeferredSettings.defaults());
        ActionDefinition old = grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "old").handler(c -> fail("Stale handler")).build();
        service.registerAction(old);
        initialize();
        Submission changed = submit("Steve", 1, "changed");
        Submission removed = submit("Alex", 1, "removed");
        service.unregisterAction(old.name());
        assertEquals("action_unavailable", service.reconcile(removed.operationId()).get().result().code());
        assertEquals(removed.operationId(), submit("Alex", 1, "removed").operationId());
        service.registerAction(grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "new")
                .parameter("amount", Parameter.enumeration("one")).handler(c -> fail("Changed handler")).build());
        service.playerJoined(steve, "Steve");
        eventually(() -> get(changed).terminal());
        assertEquals("action_definition_changed", get(changed).result().code());
        assertEquals(changed.operationId(), submit("Steve", 1, "changed").operationId());
    }

    @Test void cancelWinsBeforeHandlerAndLosesAfterFirstSideEffect() throws Exception {
        open(ActionService.DeferredSettings.defaults());
        service.registerAction(grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "1").handler(c -> fail("Cancelled handler")).build());
        initialize();
        service.playerJoined(steve, "Steve");
        Submission cancelled = submit("Steve", 1, "no-effects");
        service.tick();
        Runnable claimed = main.poll(2, TimeUnit.SECONDS);
        assertNotNull(claimed);
        assertEquals(QUEUED, get(cancelled).state());
        assertEquals(CANCELLED, service.cancel(cancelled.operationId(), CoreTest.LOCAL).state());
        claimed.run();
        assertEquals("cancelled", CoreTest.await(cancelled).code());
        service.unregisterAction("grant");
        CountDownLatch began = new CountDownLatch(1), done = new CountDownLatch(1);
        service.registerAction(grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "1").mainThread(false).handler(c -> {
            began.countDown(); done.await(3, TimeUnit.SECONDS); return ActionResult.verified();
        }).build());
        Submission running = submit("Steve", 1, "active");
        service.tick();
        try {
            assertTrue(began.await(2, TimeUnit.SECONDS));
            assertEquals("operation_not_cancellable", CoreTest.reject(409, () -> service.cancel(running.operationId(), CoreTest.LOCAL)).code());
            service.playerQuit(steve, "Steve");
        } finally { done.countDown(); }
        assertTrue(CoreTest.await(running).successful());
    }

    @Test void newReservationIsRejectedWhenJournalCannotWrite() throws Exception {
        Path journal = root.resolve("failed-journal");
        try (ActionService local = new ActionService(new OperationStore(journal, 1), new ActionService.Scheduler() {
            public void onMainThread(Runnable task) { task.run(); }
            public boolean isMainThread() { return false; }
        }, 1, 2, 1000, 1000, CoreTest.logger(), (t,p) -> {}, new PlayerDirectory(), ActionService.DeferredSettings.defaults(), "test")) {
            local.registerAction(CoreTest.action("ping").build());
            local.registerAction(grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "1").build());
            local.startDeferred(() -> {}).get(3, TimeUnit.SECONDS);
            Submission prior = local.submit("ping", Map.of(), CoreTest.LOCAL, null);
            assertTrue(CoreTest.await(prior).successful());
            Path record = journal.resolve(prior.operationId() + ".json");
            Files.delete(record);
            Files.createDirectory(record);
            Files.writeString(record.resolve("non-empty"), "blocked");
            assertEquals("storage_error", CoreTest.reject(500, () -> local.submit("grant", Map.of("player", "Steve", "amount", 1), CoreTest.LOCAL, "must-not-be-accepted")).code());
            assertEquals(1, local.getOperations().size());
            assertFalse(local.healthy());
        }
    }

    @Test void recoveredExecutionClaimFailsConservativelyAndCannotRepeat() throws Exception {
        open(ActionService.DeferredSettings.defaults());
        ActionDefinition definition = grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "1").handler(c -> fail("Interrupted effects were repeated")).build();
        service.registerAction(definition);
        initialize();
        Submission original = submit("Steve", 1, "crash");
        service.close();
        try (OperationStore journal = new OperationStore(root.resolve("journal"), 500)) {
            OperationStatus waiting = journal.get(original.operationId()).orElseThrow();
            journal.update(new OperationStatus(waiting.id(), waiting.action(), waiting.createdAt(), null, RUNNING, null,
                    waiting.initiator(), waiting.requestId(), Instant.now().toString(), null, waiting.expiresAt(), waiting.serverId()));
        }
        open(ActionService.DeferredSettings.defaults());
        service.registerAction(definition);
        service.playerJoined(steve, "Steve");
        initialize();
        assertEquals(FAILED, get(original).state());
        Submission replay = submit("Steve", 1, "crash");
        assertEquals(original.operationId(), replay.operationId());
        assertEquals("interrupted", CoreTest.await(replay).code());
        service.tick();
        assertNull(main.poll(50, TimeUnit.MILLISECONDS));
    }

    @Test void historyUsesLocalSavesAndNeverSynthesizesUuid() throws Exception {
        for (String folder : List.of("playerdata", "players/data")) {
            UUID id = UUID.randomUUID();
            Path world = root.resolve(folder.replace('/', '-'));
            Files.createDirectories(world.resolve(folder));
            Files.write(world.resolve(folder).resolve(id + ".dat"), new byte[]{1});
            Path cache = world.resolve("usercache.json");
            Files.writeString(cache, Json.GSON.toJson(List.of(Map.of("uuid", id, "name", "Steve"), Map.of("uuid", UUID.randomUUID(), "name", "Other"))));
            PlayerDirectory directory = new PlayerDirectory();
            Path bukkitWorld = folder.equals("players/data") ? world.resolve("dimensions/minecraft/overworld") : world;
            directory.loadHistory(bukkitWorld, cache);
            assertEquals(new PlayerState(PlayerState.State.OFFLINE, "Steve", id), directory.resolve("sTeVe", null));
            assertEquals(new PlayerState(PlayerState.State.NEVER_JOINED, "Other", null), directory.resolve("Other", null));
        }
    }

    @Test void rejectsUnsafePolicyAndUnavailablePlayersBeforeJournalReservation() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> grant(Parameter.Type.STRING, policy(0, 0), "1").build());
        assertThrows(IllegalArgumentException.class, () -> grant(Parameter.Type.PLAYER_NAME, policy(0, 0), "1").dangerous(true).build());
        assertThrows(IllegalArgumentException.class, () -> new ExecutionPolicy("player", false, true, DEFER, DEFER, 0, 0));
        open(ActionService.DeferredSettings.defaults());
        service.registerAction(grant(Parameter.Type.UUID, new ExecutionPolicy("player", true, true, REJECT, REJECT, 0, 0), "1").build());
        initialize();
        assertEquals("player_never_joined", CoreTest.reject(409, () -> submit(steve.toString(), 1, "unknown")).code());
        service.playerJoined(steve, "Steve"); service.playerQuit(steve, "Steve");
        assertEquals("player_offline", CoreTest.reject(409, () -> submit(steve.toString(), 1, "offline")).code());
        assertTrue(service.getOperations().isEmpty());
    }
}
