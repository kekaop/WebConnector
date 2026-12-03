package com.eldryn.webconnector;

import com.eldryn.webconnector.api.*;
import com.eldryn.webconnector.core.*;
import com.eldryn.webconnector.http.HttpGateway;
import com.eldryn.webconnector.http.SecurityPolicy;
import org.bukkit.World;
import org.bukkit.entity.Player;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static com.eldryn.webconnector.api.ExecutionPolicy.OnUnavailable.DEFER;
import static org.junit.jupiter.api.Assertions.*;

class PlatformExecutionTest {
    @TempDir Path journal;

    @Test void registrationIsAvailableDuringStartupAndAsyncRequestsWaitForTheJournal() throws Exception {
        var scheduler = new TestScheduler();
        try (ActionService service = new ActionService(scheduler, CoreTest.logger(), (t,p) -> {}, new PlayerDirectory());
             HttpGateway http = new HttpGateway(service, new SecurityPolicy(List.of(new SecurityPolicy.Key("demo", CoreTest.SECRET,
                     true, null, Set.of("*"), Set.of(), false)), List.of(), false),
                     new HttpGateway.Settings("127.0.0.1", 0, "/api", "X-Shared-Secret", 1024, 2, 1000, 4, Set.of("POST")))) {
            service.registerAction(CoreTest.action("ping").mainThread(false).exposeHttp(true).build());
            http.start();
            var pending = service.submitAsync("ping", Map.of(), CoreTest.LOCAL, "startup");
            assertFalse(pending.isDone());
            assertTrue(service.hasAction("ping"));
            assertTrue(service.getOperations().isEmpty());
            var client = HttpClient.newHttpClient();
            for (String endpoint : List.of("server", "ping", "operations/" + UUID.randomUUID())) {
                var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + http.port() + "/api/" + endpoint))
                        .header("X-Shared-Secret", CoreTest.SECRET);
                if (endpoint.equals("ping")) request.POST(HttpRequest.BodyPublishers.noBody());
                assertEquals(503, client.send(request.build(), HttpResponse.BodyHandlers.ofString()).statusCode());
            }
            service.recover(new OperationStore(journal, 100), 1, 8, 1000, 1000, ActionService.DeferredSettings.defaults(), "test");
            service.startDeferred(() -> {}).get(3, TimeUnit.SECONDS);
            service.ready().get(3, TimeUnit.SECONDS);
            assertTrue(CoreTest.await(pending.get(3, TimeUnit.SECONDS)).successful());
            assertEquals(1, service.getOperations().size());
        }
    }

    @Test void retiredEntityCallbackReleasesItsClaimAndSchedulesNextSessionOnlyOnce() throws Exception {
        TestScheduler scheduler = new TestScheduler();
        UUID playerId = UUID.randomUUID();
        var profile = (Player) Proxy.newProxyInstance(Player.class.getClassLoader(), new Class<?>[]{Player.class}, (p,m,a) -> {
            throw new AssertionError("Unexpected lookup in operation engine: " + m.getName());
        });
        AtomicInteger delivered = new AtomicInteger();
        try (ActionService service = new ActionService(new OperationStore(journal, 100), scheduler, 1, 8, 1000, 1000,
                CoreTest.logger(), (t,p) -> {})) {
            service.registerAction(CoreTest.action("reward").parameter("player", Parameter.required(Parameter.Type.PLAYER_NAME))
                    .execution(new ExecutionPolicy("player", true, true, DEFER, DEFER, 0, 0), "test").playerThread()
                    .handler(context -> {
                        assertSame(profile, context.onlinePlayer());
                        assertEquals(playerId, context.player().uuid());
                        delivered.incrementAndGet();
                        return ActionResult.success();
                    }).build());
            var submission = service.submit("reward", Map.of("player", "Actor"), CoreTest.LOCAL, "one");
            service.playerJoined(playerId, "Actor");
            var first = nextEntity(service, scheduler);
            service.playerQuit(playerId, "Actor");
            first.retired.run();
            for (int i = 0; i < 80 && service.getOperation(submission.operationId()).orElseThrow().state() != OperationStatus.State.WAITING_PLAYER; i++) Thread.sleep(10);
            assertEquals(OperationStatus.State.WAITING_PLAYER, service.getOperation(submission.operationId()).orElseThrow().state());
            assertFalse(submission.completion().isDone());
            service.playerJoined(playerId, "Actor");
            nextEntity(service, scheduler).task.accept(profile);
            assertTrue(CoreTest.await(submission).successful());
            first.task.accept(profile);
            assertEquals(1, delivered.get());
            assertTrue(scheduler.globals.isEmpty());
        }
    }

    @Test void asyncHandlerRetainsItsDeadlineAfterReleasingTheGameThread() throws Exception {
        TestScheduler scheduler = new TestScheduler();
        try (ActionService service = new ActionService(new OperationStore(journal, 100), scheduler, 1, 8, 1000, 1000,
                CoreTest.logger(), (t,p) -> {})) {
            var handlerResult = new CompletableFuture<ActionResult>();
            service.registerAction(CoreTest.action("async").timeout(Duration.ofMillis(300)).asyncHandler(c -> handlerResult).build());
            Submission submission = service.submit("async", Map.of(), CoreTest.LOCAL, "async-test");
            Runnable invocation = scheduler.globals.poll(3, TimeUnit.SECONDS);
            assertNotNull(invocation);
            invocation.run();
            assertEquals("timeout", CoreTest.await(submission).code());
            handlerResult.complete(ActionResult.success());
            assertEquals(OperationStatus.State.FAILED, service.getOperation(submission.operationId()).orElseThrow().state());
        }
    }

    private static EntityTask nextEntity(ActionService service, TestScheduler scheduler) throws InterruptedException {
        for (int i = 0; i < 100; i++) {
            service.tick();
            EntityTask next = scheduler.entities.poll(10, TimeUnit.MILLISECONDS);
            if (next != null) return next;
        }
        return fail("No entity callback was scheduled");
    }

    private record EntityTask(Consumer<Player> task, Runnable retired) { }
    private static final class TestScheduler implements ActionService.Scheduler {
        final BlockingQueue<Runnable> globals = new LinkedBlockingQueue<>();
        final BlockingQueue<EntityTask> entities = new LinkedBlockingQueue<>();
        @Override public void onMainThread(Runnable task) { globals.add(task); }
        @Override public boolean isMainThread() { return false; }
        @Override public boolean isRegionThreaded() { return true; }
        @Override public void onPlayerThread(UUID id, Consumer<Player> task, Runnable retired) { entities.add(new EntityTask(task, retired)); }
        @Override public void onRegionThread(World world, int x, int z, Runnable task) { globals.add(task); }
    }
}
