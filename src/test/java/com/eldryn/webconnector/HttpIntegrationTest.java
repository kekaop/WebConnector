package com.eldryn.webconnector;

import com.eldryn.webconnector.api.*;
import com.eldryn.webconnector.core.*;
import com.eldryn.webconnector.http.*;
import com.eldryn.webconnector.events.*;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import java.net.*;
import java.net.http.*;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static org.junit.jupiter.api.Assertions.*;

class HttpIntegrationTest {
    @TempDir Path root;
    ActionService service;
    HttpGateway gateway;
    HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    @BeforeEach void start() throws Exception {
        service = new ActionService(new OperationStore(root, 100), new ActionService.Scheduler() {
            public void onMainThread(Runnable task) { task.run(); }
            public boolean isMainThread() { return false; }
        }, 2, 16, 1000, 1000, CoreTest.logger(), (t,p) -> {});
        service.registerAction(CoreTest.action("ping").exposeHttp(true).build());
        service.registerAction(CoreTest.action("private").build());
        service.registerAction(CoreTest.action("danger").dangerous(true).exposeHttp(true).build());
        gateway = new HttpGateway(service, policy(), new HttpGateway.Settings("127.0.0.1", 0, "/api", "X-Shared-Secret", 1024, 2, 1000, 4, Set.of("POST")));
        gateway.start();
    }
    SecurityPolicy policy() { return new SecurityPolicy(List.of(
            new SecurityPolicy.Key("test", CoreTest.SECRET, true, null, Set.of("*"), Set.of(), false),
            new SecurityPolicy.Key("other", CoreTest.SECRET+"other", true, null, Set.of("*"), Set.of(), false)), List.of(), false); }
    @AfterEach void stop() throws Exception { gateway.close(); service.close(); }
    HttpRequest.Builder request(String path) { return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + gateway.port() + path)).timeout(Duration.ofSeconds(5)); }
    HttpResponse<String> send(String path, String method, String body, String secret, String key) throws Exception {
        HttpRequest.Builder b = request(path).header("Content-Type", "application/json");
        if (secret != null) b.header("X-Shared-Secret", secret);
        if (key != null) b.header("Idempotency-Key", key);
        return client.send(b.method(method, HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
    }
    @Test void authorizationMethodsRoutingAndSuccess() throws Exception {
        assertEquals(401, send("/api/ping", "POST", "{}", null, null).statusCode());
        assertEquals(401, send("/api/ping", "POST", "{}", "wrong", null).statusCode());
        assertEquals(405, send("/api/ping", "GET", "", CoreTest.SECRET, null).statusCode());
        assertEquals(404, send("/api2/ping", "POST", "{}", CoreTest.SECRET, null).statusCode());
        assertEquals(404, send("/api/private", "POST", "{}", CoreTest.SECRET, null).statusCode());
        assertEquals(403, send("/api/danger", "POST", "{}", CoreTest.SECRET, null).statusCode());
        HttpResponse<String> response = send("/api/ping", "POST", "{}", CoreTest.SECRET, null);
        assertEquals(200, response.statusCode()); assertEquals("success", Json.object(response.body()).get("status"));
        assertTrue(response.headers().firstValue("X-Request-ID").isPresent());
        assertEquals("no-store", response.headers().firstValue("Cache-Control").orElseThrow());
    }
    @Test void malformedOversizedAndUnknownPayloadsAreRejected() throws Exception {
        for (String json : List.of("[]", "null", "{\"a\":1,\"a\":2}", "{\"a\":{}}", "x".repeat(2048)))
            assertEquals(400, send("/api/ping", "POST", json, CoreTest.SECRET, null).statusCode());
        HttpResponse<String> noContentType = client.send(request("/api/ping").header("X-Shared-Secret", CoreTest.SECRET).POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(400, noContentType.statusCode());
    }
    @Test void duplicateHeadersRejected() throws Exception {
        var request = request("/api/ping").header("X-Shared-Secret", CoreTest.SECRET).header("X-Shared-Secret", "other").POST(HttpRequest.BodyPublishers.noBody()).build();
        assertEquals(400, client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
    }
    @Test void invalidPreferHeaderCannotExecuteAnAction() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        service.registerAction(CoreTest.action("side-effect").exposeHttp(true).handler(c -> { calls.incrementAndGet(); return ActionResult.success(); }).build());
        var request = request("/api/side-effect").header("X-Shared-Secret", CoreTest.SECRET).header("Content-Type", "application/json")
                .header("Prefer", "respond-async").header("Prefer", "respond-async").POST(HttpRequest.BodyPublishers.ofString("{}")).build();
        assertEquals(400, client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
        assertEquals(0, calls.get()); assertTrue(service.getOperations().isEmpty());
    }
    @Test void malformedUtf8IsRejectedBeforeExecution() throws Exception {
        byte[] malformed = new byte[] {'{', '"', 'x', '"', ':', '"', (byte) 0xc3, '"', '}'};
        var request = request("/api/ping").header("X-Shared-Secret", CoreTest.SECRET).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(malformed)).build();
        assertEquals(400, client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode()); assertTrue(service.getOperations().isEmpty());
    }
    @Test void asyncPollingOwnershipAndIdempotencyConflict() throws Exception {
        CountDownLatch started = new CountDownLatch(1), release = new CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger();
        service.registerAction(CoreTest.action("grant").parameter("player", Parameter.required(Parameter.Type.PLAYER_NAME))
                .asynchronous(true).mainThread(false).exposeHttp(true).requireIdempotency(true).handler(c -> { calls.incrementAndGet(); started.countDown(); release.await(); return ActionResult.success(); }).build());
        try {
            var response = send("/api/grant", "POST", "{\"player\":\"Steve\"}", CoreTest.SECRET, "order-1"); assertEquals(202, response.statusCode());
            String operation = String.valueOf(Json.object(response.body()).get("operation_id")); assertTrue(started.await(2, TimeUnit.SECONDS));
            var polling = send("/api/operations/" + operation, "GET", "", CoreTest.SECRET, null);
            assertEquals(200, polling.statusCode()); assertTrue(polling.body().contains("RUNNING"));
            assertEquals(404, send("/api/operations/"+operation, "GET", "", CoreTest.SECRET+"other", null).statusCode());
            assertEquals(405, send("/api/operations/"+operation, "POST", "{}", CoreTest.SECRET, null).statusCode());
            assertEquals(409, send("/api/grant", "POST", "{\"player\":\"Alex\"}", CoreTest.SECRET, "order-1").statusCode());
            var replay = send("/api/grant", "POST", "{\"player\":\"Steve\"}", CoreTest.SECRET, "order-1");
            assertEquals(operation, Json.object(replay.body()).get("operation_id")); release.countDown();
            for (int i=0; i<50 && !service.getOperation(UUID.fromString(operation)).orElseThrow().terminal(); i++) Thread.sleep(10);
            assertEquals(200, send("/api/grant", "POST", "{\"player\":\"Steve\"}", CoreTest.SECRET, "order-1").statusCode());
            assertEquals(1, calls.get());
        } finally { release.countDown(); }
    }
    @Test void failedOperationReturnsSanitized500AndRequestId() throws Exception {
        service.registerAction(CoreTest.action("fail").exposeHttp(true).handler(c -> { throw new Exception(CoreTest.SECRET); }).build());
        var response = send("/api/fail", "POST", "{}", CoreTest.SECRET, "failed");
        assertEquals(500, response.statusCode()); assertFalse(response.body().contains(CoreTest.SECRET)); assertTrue(Json.object(response.body()).containsKey("request_id"));
    }
    @Test void ipRateLimitReturns429BeforeAuth() throws Exception {
        gateway.close(); gateway = new HttpGateway(service, policy(), new HttpGateway.Settings("127.0.0.1", 0, "/api", "X-Shared-Secret", 1024, 2, 1, 2, Set.of("POST"))); gateway.start();
        assertEquals(401, send("/api/ping", "POST", "{}", "wrong", null).statusCode());
        var second = send("/api/ping", "POST", "{}", CoreTest.SECRET, null);
        assertEquals(429, second.statusCode());
        long retry = Long.parseLong(second.headers().firstValue("Retry-After").orElseThrow());
        assertTrue(retry >= 1 && retry <= 60);
        assertEquals(retry, ((Number) Json.object(second.body()).get("retry_after")).longValue());
    }
    @Test void keyRotationTakesEffectWithoutLosingOperations() throws Exception {
        var first = send("/api/ping", "POST", "{}", CoreTest.SECRET, "kept");
        gateway.security(new SecurityPolicy(List.of(new SecurityPolicy.Key("test", CoreTest.SECRET + "new", true, null, Set.of("*"), Set.of(), false)), List.of(), false));
        assertEquals(401, send("/api/ping", "POST", "{}", CoreTest.SECRET, "kept").statusCode());
        var replay = send("/api/ping", "POST", "{}", CoreTest.SECRET + "new", "kept");
        assertEquals(Json.object(first.body()).get("operation_id"), Json.object(replay.body()).get("operation_id"));
    }
    @Test void deferredOperationReturnsImmediatelyAndSupportsCancellationAndReplay() throws Exception {
        service.registerAction(deferredGrant());
        var submitted = send("/api/care-package", "POST", "{\"player\":\"Steve\"}", CoreTest.SECRET, "p1");
        var response = Json.object(submitted.body());
        assertEquals(202, submitted.statusCode());
        assertEquals("WAITING_FIRST_JOIN", response.get("state"));
        String location = submitted.headers().firstValue("Location").orElseThrow();
        assertEquals("/api/operations/" + response.get("operation_id"), location);
        var polling = send(location, "GET", "", CoreTest.SECRET, null);
        assertTrue(polling.body().contains("\"expires_at\":null"));
        assertTrue(polling.body().contains("player_never_joined"));
        assertEquals(404, send(location + "/cancel", "POST", "", CoreTest.SECRET + "other", null).statusCode());
        assertEquals(405, send(location + "/cancel", "GET", "", CoreTest.SECRET, null).statusCode());
        var cancelled = send(location + "/cancel", "POST", "", CoreTest.SECRET, null);
        assertEquals(200, cancelled.statusCode());
        assertTrue(cancelled.body().contains("CANCELLED"));
        assertEquals(200, send(location + "/cancel", "POST", "", CoreTest.SECRET, null).statusCode());
        var replay = Json.object(send("/api/care-package", "POST", "{\"player\":\"Steve\"}", CoreTest.SECRET, "p1").body());
        assertEquals(response.get("operation_id"), replay.get("operation_id"));
        assertEquals(true, replay.get("replayed"));
        assertEquals("CANCELLED", replay.get("state"));
    }
    private ActionDefinition deferredGrant() {
        return CoreTest.action("care-package").parameter("player", Parameter.required(Parameter.Type.PLAYER_NAME))
                .exposeHttp(true).requireIdempotency(true).mainThread(false)
                .execution(new ExecutionPolicy("player", true, true, ExecutionPolicy.OnUnavailable.DEFER,
                        ExecutionPolicy.OnUnavailable.DEFER, 0, 0), "1").handler(c -> ActionResult.verified()).build();
    }
    @Test void whitelistTrustsOnlyConfiguredProxyHopsAndAppliesKeyRanges() throws Exception {
        var key = new SecurityPolicy.Key("test", CoreTest.SECRET, true, null, Set.of("*"), Set.of(), false,
                List.of("203.0.113.8", "2001:db8:20::/64"));
        gateway.security(new SecurityPolicy(List.of(key), true, List.of("203.0.113.0/24"), List.of(), false));
        assertEquals(403, forwarded("203.0.113.8").statusCode());
        gateway.security(new SecurityPolicy(List.of(key), true, List.of("203.0.113.0/24", "2001:db8::/32"),
                List.of("127.0.0.1", "10.0.0.0/8"), false));
        assertEquals(200, forwarded("192.0.2.77, 203.0.113.8, 10.1.1.18").statusCode());
        assertEquals(403, forwarded("203.0.113.8, 203.0.113.9, 10.1.1.18").statusCode());
        assertEquals(200, forwarded("2001:db8:20::42, 10.1.1.18").statusCode());
        assertEquals(403, forwarded("2001:db8:21::42, 10.1.1.18").statusCode());
        assertEquals(400, forwarded("203.0.113.8, invalid").statusCode());
        gateway.security(new SecurityPolicy(List.of(key), true, List.of(), List.of("127.0.0.1"), false));
        assertEquals(403, forwarded("203.0.113.8").statusCode());
        assertEquals(4L, gateway.statistics().get("ip_forbidden"));
    }
    private HttpResponse<String> forwarded(String address) throws Exception {
        var request = request("/api/ping").header("X-Shared-Secret", CoreTest.SECRET).header("X-Forwarded-For", address)
                .POST(HttpRequest.BodyPublishers.noBody()).build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }
    @Test void ipv6RequestUsesTheTcpPeerAndPerKeyCidr() throws Exception {
        var key = new SecurityPolicy.Key("test", CoreTest.SECRET, true, null, Set.of("*"), Set.of(), false, List.of("::1/128"));
        var policy = new SecurityPolicy(List.of(key), true, List.of("::/64"), List.of(), false);
        var settings = new HttpGateway.Settings("::1", 0, "/api", "X-Shared-Secret", 1024, 2, 1000, 4, Set.of("POST"));
        try (HttpGateway ipv6 = new HttpGateway(service, policy, settings)) {
            ipv6.start();
            var request = HttpRequest.newBuilder(URI.create("http://[::1]:" + ipv6.port() + "/api/ping"))
                    .header("X-Shared-Secret", CoreTest.SECRET).header("X-Real-IP", "192.0.2.1")
                    .POST(HttpRequest.BodyPublishers.noBody()).build();
            try {
                assertEquals(200, client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
            } catch (ConnectException e) {
                if (!String.valueOf(e.getMessage()).contains("Permission denied")) throw e;
                Assumptions.abort("The host denies loopback IPv6 socket connections");
            }
        }
    }
    @Test void parallelDeferredRetriesReserveOnlyOneOperation() throws Exception {
        service.registerAction(deferredGrant());
        var request = request("/api/care-package").header("X-Shared-Secret", CoreTest.SECRET).header("Idempotency-Key", "simultaneous")
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"player\":\"Steve\"}")).build();
        List<CompletableFuture<HttpResponse<String>>> pending = new ArrayList<>();
        for (int i = 0; i < 12; i++) pending.add(client.sendAsync(request, HttpResponse.BodyHandlers.ofString()));
        Set<Object> operations = new HashSet<>();
        for (var call : pending) {
            var response = call.get(5, TimeUnit.SECONDS);
            assertEquals(202, response.statusCode());
            operations.add(Json.object(response.body()).get("operation_id"));
        }
        assertEquals(1, operations.size());
        assertEquals(1, service.getOperations().size());
    }
    @Test void globalIpKeyActionAndAuthFailureBucketsAreIndependent() throws Exception {
        HttpRateLimits.Rule wide = new HttpRateLimits.Rule(600, 50);
        HttpRateLimits.Rule tight = new HttpRateLimits.Rule(1, 1);
        List<HttpRateLimits.Settings> cases = List.of(
                new HttpRateLimits.Settings(true, tight, wide, wide, wide, wide, 8),
                new HttpRateLimits.Settings(true, wide, tight, wide, wide, wide, 8),
                new HttpRateLimits.Settings(true, wide, wide, tight, wide, wide, 8),
                new HttpRateLimits.Settings(true, wide, wide, wide, tight, wide, 8));
        for (int i = 0; i < cases.size(); i++) {
            gateway.configure(policy(), cases.get(i));
            assertEquals(200, send("/api/ping", "POST", "{}", CoreTest.SECRET, "allowed-" + i).statusCode());
            var limited = send("/api/ping", "POST", "{}", CoreTest.SECRET, "denied-" + i);
            assertEquals(429, limited.statusCode());
            long retry = Long.parseLong(limited.headers().firstValue("Retry-After").orElseThrow());
            assertTrue(retry >= 55 && retry <= 60);
            assertEquals("rate_limited", Json.object(limited.body()).get("code"));
            assertEquals(i + 1, service.getOperations().size());
        }
        gateway.configure(policy(), new HttpRateLimits.Settings(true, wide, wide, wide, wide, tight, 8));
        assertEquals(200, send("/api/ping", "POST", "{}", CoreTest.SECRET, "valid-refunds-failure-budget").statusCode());
        assertEquals(401, send("/api/ping", "POST", "{}", "bad", "unused").statusCode());
        assertEquals(429, send("/api/ping", "POST", "{}", "bad", "unused").statusCode());
        assertEquals(429, send("/api/ping", "POST", "{}", CoreTest.SECRET, "unused").statusCode());
        gateway.configure(policy(), new HttpRateLimits.Settings(true, wide, wide, wide, wide, wide, 8));
        assertEquals(200, send("/api/ping", "POST", "{}", CoreTest.SECRET, "unused").statusCode());
        assertEquals(1L, gateway.statistics().get("authentication_failures"));
        assertEquals(6L, gateway.statistics().get("rate_limited"));
    }
    @Test void liveHttpLimitsDoNotBlockPreviouslyAcceptedGameWork() throws Exception {
        service.registerAction(deferredGrant());
        var first = send("/api/care-package", "POST", "{\"player\":\"Steve\"}", CoreTest.SECRET, "game");
        UUID id = UUID.fromString((String) Json.object(first.body()).get("operation_id"));
        HttpRateLimits.Rule tight = new HttpRateLimits.Rule(1, 1);
        gateway.configure(policy(), new HttpRateLimits.Settings(true, tight, tight, tight, tight, tight, 1));
        assertEquals(200, send("/api/server", "GET", "", CoreTest.SECRET, null).statusCode());
        assertEquals(429, send("/api/server", "GET", "", CoreTest.SECRET, null).statusCode());
        service.playerJoined(UUID.randomUUID(), "Steve");
        for (int i = 0; i < 100 && !service.getOperation(id).orElseThrow().terminal(); i++) { service.tick(); Thread.sleep(10); }
        assertEquals(OperationStatus.State.COMPLETED, service.getOperation(id).orElseThrow().state());
    }
    @Test void revokingTheOriginalKeyPreventsDispatch() throws Exception {
        service.registerAction(deferredGrant());
        var first = send("/api/care-package", "POST", "{\"player\":\"Steve\"}", CoreTest.SECRET, "revoked");
        UUID id = UUID.fromString((String) Json.object(first.body()).get("operation_id"));
        gateway.security(new SecurityPolicy(List.of(new SecurityPolicy.Key("other", CoreTest.SECRET+"other", true, null,
                Set.of("*"), Set.of(), false)), List.of(), false));
        service.playerJoined(UUID.randomUUID(), "Steve");
        for (int i = 0; i < 100 && !service.getOperation(id).orElseThrow().terminal(); i++) { service.tick(); Thread.sleep(10); }
        assertEquals("action_unavailable", service.getOperation(id).orElseThrow().result().code());
        assertEquals(404, send("/api/operations/" + id, "GET", "", CoreTest.SECRET + "other", null).statusCode());
    }
    @Test void concurrencyRejectsBeforeSubmission() throws Exception {
        HttpRateLimits.Rule wide = new HttpRateLimits.Rule(600, 50);
        gateway.configure(policy(), new HttpRateLimits.Settings(true, wide, wide, wide, wide, wide, 1));
        CountDownLatch started = new CountDownLatch(1), done = new CountDownLatch(1);
        service.registerAction(CoreTest.action("holding").exposeHttp(true).mainThread(false).handler(c -> {
            started.countDown(); done.await(3, TimeUnit.SECONDS); return ActionResult.success();
        }).build());
        var first = client.sendAsync(request("/api/holding").header("X-Shared-Secret", CoreTest.SECRET)
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
        try {
            assertTrue(started.await(2, TimeUnit.SECONDS));
            assertEquals(429, send("/api/ping", "POST", "{}", CoreTest.SECRET, "busy").statusCode());
            assertEquals(1, service.getOperations().size());
        } finally { done.countDown(); }
        assertEquals(200, first.get(2, TimeUnit.SECONDS).statusCode());
    }
    @Test void serverIdentityAndIdempotencyAreLocalToEachInstance() throws Exception {
        var first = send("/api/ping", "POST", "{}", CoreTest.SECRET, "network");
        try (ActionService other = new ActionService(new OperationStore(root.resolve("other"), 50), new ActionService.Scheduler() {
            public void onMainThread(Runnable task) { task.run(); }
            public boolean isMainThread() { return false; }
        }, 1, 4, 1000, 1000, CoreTest.logger(), (t,p) -> {});
             HttpGateway second = new HttpGateway(other, policy(), gateway.settings(), null, new HttpGateway.ServerInfo("survival-02", "Survival", "2.0.0", true))) {
            other.registerAction(CoreTest.action("ping").exposeHttp(true).build());
            second.start();
            var url = "http://127.0.0.1:" + second.port() + "/api/";
            var server = client.send(HttpRequest.newBuilder(URI.create(url + "server")).header("X-Shared-Secret", CoreTest.SECRET).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, server.statusCode());
            assertEquals("survival-02", Json.object(server.body()).get("server_id"));
            var accepted = client.send(HttpRequest.newBuilder(URI.create(url + "ping")).header("X-Shared-Secret", CoreTest.SECRET)
                    .header("Idempotency-Key", "network").POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, accepted.statusCode());
            assertNotEquals(Json.object(first.body()).get("operation_id"), Json.object(accepted.body()).get("operation_id"));
        }
    }
    @Test void webhookRetriesSignedBytesAndPreservesEventIdentity() throws Exception {
        AtomicInteger attempts = new AtomicInteger(); BlockingQueue<Map<String,String>> received = new LinkedBlockingQueue<>();
        HttpServer receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        receiver.createContext("/hook", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            received.add(Map.of("body", body, "id", exchange.getRequestHeaders().getFirst("X-WebConnector-Id"),
                    "timestamp", exchange.getRequestHeaders().getFirst("X-WebConnector-Timestamp"), "signature", exchange.getRequestHeaders().getFirst("X-WebConnector-Signature")));
            exchange.sendResponseHeaders(attempts.incrementAndGet() < 3 ? 503 : 204, -1); exchange.close();
        }); receiver.start();
        try (WebhookDispatcher dispatcher = new WebhookDispatcher("test", 4, 3, Duration.ofSeconds(2), 20, CoreTest.logger())) {
            dispatcher.routes(List.of(route("join", "player.join", receiver.getAddress().getPort(), Map.of("world", "lobby"), false)));
            dispatcher.publish("player.join", Map.of("world", "other")); assertNull(received.poll(50, TimeUnit.MILLISECONDS));
            dispatcher.publish("player.join", Map.of("player", "Steve", "world", "lobby"));
            Map<String,String> first = received.poll(3, TimeUnit.SECONDS); assertNotNull(first);
            Map<String,String> second = received.poll(3, TimeUnit.SECONDS), third = received.poll(3, TimeUnit.SECONDS);
            assertEquals(first, second); assertEquals(first, third);
            assertEquals(WebhookDispatcher.sign(CoreTest.SECRET, first.get("timestamp"), first.get("body")), first.get("signature"));
            assertEquals("player.join", Json.object(first.get("body")).get("type"));
            assertEquals("test", Json.object(first.get("body")).get("server"));
        } finally { receiver.stop(0); }
    }
    @Test void webhookDoesNotRetryPermanentErrorsAndSupportsLegacyMapping() throws Exception {
        AtomicInteger calls = new AtomicInteger(); BlockingQueue<String> bodies = new LinkedBlockingQueue<>();
        HttpServer receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        receiver.createContext("/hook", e -> { bodies.add(new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)); calls.incrementAndGet(); e.sendResponseHeaders(400, -1); e.close(); }); receiver.start();
        try (WebhookDispatcher dispatcher = new WebhookDispatcher("test", 4, 3, Duration.ofSeconds(1), 10, CoreTest.logger())) {
            dispatcher.routes(List.of(route("PlayerJoinEvent", "player.join", receiver.getAddress().getPort(), Map.of(), true)));
            dispatcher.publish("player.join", Map.of("player", "Steve"));
            String body = bodies.poll(2, TimeUnit.SECONDS); assertNotNull(body);
            assertEquals("Steve", Json.object(body).get("player")); assertEquals("PlayerJoinEvent", Json.object(body).get("event"));
            Thread.sleep(100); assertEquals(1, calls.get());
        } finally { receiver.stop(0); }
    }
    @Test void disablingRouteCancelsPendingRetry() throws Exception {
        CountDownLatch received = new CountDownLatch(1); AtomicInteger calls = new AtomicInteger();
        HttpServer receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        receiver.createContext("/hook", e -> { e.getRequestBody().readAllBytes(); calls.incrementAndGet(); e.sendResponseHeaders(503, -1); e.close(); received.countDown(); }); receiver.start();
        try (WebhookDispatcher dispatcher = new WebhookDispatcher("test", 1, 3, Duration.ofSeconds(1), 200, CoreTest.logger())) {
            dispatcher.routes(List.of(route("join", "player.join", receiver.getAddress().getPort(), Map.of(), false)));
            dispatcher.publish("player.join", Map.of()); assertTrue(received.await(2, TimeUnit.SECONDS)); dispatcher.routes(List.of());
            Thread.sleep(400); assertEquals(1, calls.get());
        } finally { receiver.stop(0); }
    }
    static WebhookDispatcher.Route route(String name, String type, int port, Map<String,String> filters, boolean legacy) {
        return new WebhookDispatcher.Route(name, type, URI.create("http://127.0.0.1:"+port+"/hook"), CoreTest.SECRET, Map.of(), filters, legacy, "event");
    }
}
