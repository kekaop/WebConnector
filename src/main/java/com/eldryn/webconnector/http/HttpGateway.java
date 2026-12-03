package com.eldryn.webconnector.http;

import com.eldryn.webconnector.api.*;
import com.eldryn.webconnector.core.*;
import com.google.gson.*;
import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

public final class HttpGateway implements AutoCloseable {
    public record Settings(String host, int port, String path, String header, int maxBodyBytes,
                           int timeoutSeconds, int ipLimit, int threads, Set<String> methods) { }
    public record ServerInfo(String id, String name, String pluginVersion, boolean deferredActions) { }
    private record Policy(SecurityPolicy security, HttpRateLimits limits) { }
    private static final Gson HTTP_JSON = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
    private final ActionService service;
    private volatile Policy policy;
    private final Settings settings;
    private final ServerInfo info;
    private final HttpServer server;
    private final ThreadPoolExecutor executor;
    private final ScheduledThreadPoolExecutor timer;
    private final RateLimiter ipLimiter = new RateLimiter(20000);
    private final AtomicInteger active = new AtomicInteger();
    private final LongAdder incoming = new LongAdder(), allowed = new LongAdder(), blocked = new LongAdder(),
            limited = new LongAdder(), authFailed = new LongAdder();
    public HttpGateway(ActionService service, SecurityPolicy security, Settings settings) throws IOException {
        this(service, security, settings, null, new ServerInfo("minecraft", "minecraft", "2.0.0", true));
    }
    public HttpGateway(ActionService service, SecurityPolicy security, Settings settings,
                       HttpRateLimits.Settings limits, ServerInfo info) throws IOException {
        this.service = service; this.settings = settings; this.info = info;
        this.policy = new Policy(security, limits == null ? null : new HttpRateLimits(limits));
        server = HttpServer.create(new InetSocketAddress(settings.host, settings.port), 64);
        executor = new ThreadPoolExecutor(settings.threads, settings.threads, 0, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(64), ActionService.factory("http"), new ThreadPoolExecutor.CallerRunsPolicy());
        timer = new ScheduledThreadPoolExecutor(1, ActionService.factory("http-timeouts")); timer.setRemoveOnCancelPolicy(true);
        server.setExecutor(executor); server.createContext("/", this::handle);
        service.httpCallers(this::resolveCaller);
    }
    public void start() { server.start(); }
    public int port() { return server.getAddress().getPort(); }
    public Settings settings() { return settings; }
    public void security(SecurityPolicy value) { policy = new Policy(value, policy.limits()); }
    public void configure(SecurityPolicy security, HttpRateLimits.Settings settings) {
        HttpRateLimits previous = policy.limits();
        HttpRateLimits next = settings == null ? null : previous != null && previous.settings().equals(settings) ? previous : new HttpRateLimits(settings);
        policy = new Policy(security, next);
    }
    public Caller resolveCaller(String identity, String address) { return policy.security().resolveCaller(identity, address); }
    public Map<String, Long> statistics() {
        return Map.of("incoming", incoming.sum(), "allowed", allowed.sum(), "ip_forbidden", blocked.sum(),
                "rate_limited", limited.sum(), "authentication_failures", authFailed.sum(), "active", (long) active.get());
    }
    private void handle(HttpExchange exchange) throws IOException {
        incoming.increment();
        int concurrent = active.incrementAndGet();
        UUID requestId = UUID.randomUUID();
        ScheduledFuture<?> deadline = null;
        try {
            Policy current = policy;
            HttpRateLimits limits = current.limits();
            if (limits != null && limits.settings().enabled() && concurrent > limits.settings().concurrent()) throw HttpRateLimits.exceeded(1);
            deadline = timer.schedule(exchange::close, settings.timeoutSeconds + 1L, TimeUnit.SECONDS);
            if (limits != null) limits.global();
            SecurityPolicy.Client client = current.security().clientAddress(exchange.getRemoteAddress().getAddress(),
                    exchange.getRequestHeaders().get("X-Forwarded-For"), exchange.getRequestHeaders().get("X-Real-IP"));
            String address = InetAddress.getByAddress(client.address().getAddress()).getHostAddress();
            if (limits != null) limits.ip(address);
            else if (!ipLimiter.acquire(address, settings.ipLimit)) throw HttpRateLimits.exceeded(ipLimiter.retryAfterSeconds());
            current.security().checkAddress(client.address());
            Caller caller;
            if (limits != null) limits.beginAuthentication(address);
            boolean badCredential = false;
            try { caller = current.security().authenticate(client.address(), singleHeader(exchange, settings.header), client.direct()); }
            catch (ActionException e) {
                if (e.httpStatus() == 401) {
                    authFailed.increment();
                    badCredential = true;
                }
                throw e;
            } finally { if (limits != null && !badCredential) limits.refundAuthentication(address); }
            if (limits != null) limits.key(caller.name());
            String path = exchange.getRequestURI().getRawPath();
            String prefix = settings.path + "/";
            if (!path.startsWith(prefix) || exchange.getRequestURI().getRawQuery() != null || path.contains("%")) throw new ActionException(404, "not_found", "Endpoint not found");
            String resource = path.substring(prefix.length());
            if (resource.equals("server") && exchange.getRequestMethod().equals("GET")) {
                if (limits == null) service.limitRead(caller);
                allowed.increment();
                String status = !service.healthy() ? "unavailable" : !service.playerDirectoryReady() ? "starting" : "ready";
                Map<String, Object> body = envelope(status, requestId);
                body.put("server_name", info.name());
                body.put("plugin_version", info.pluginVersion());
                body.put("api_version", "2");
                body.put("capabilities", Map.of("deferred_actions", info.deferredActions(), "idempotency", true, "operation_cancellation", true));
                send(exchange, status.equals("ready") ? 200 : 503, body);
                return;
            }
            if (resource.startsWith("operations/")) {
                service.requireReady();
                if (limits == null) service.limitRead(caller);
                String operationPath = resource.substring("operations/".length());
                boolean cancel = operationPath.endsWith("/cancel");
                requireMethod(exchange, cancel ? Set.of("POST") : Set.of("GET"));
                String text = cancel ? operationPath.substring(0, operationPath.length() - "/cancel".length()) : operationPath;
                UUID id;
                try { id = UUID.fromString(text); if (!id.toString().equalsIgnoreCase(text)) throw new IllegalArgumentException(); }
                catch (IllegalArgumentException e) { throw new ActionException(400, "invalid_operation", "Invalid operation ID"); }
                allowed.increment();
                OperationStatus operation = cancel ? service.cancel(id, caller) : service.getOperation(id, caller)
                        .orElseThrow(() -> new ActionException(404, "not_found", "Operation not found"));
                Map<String, Object> body = envelope(operation.state().name().toLowerCase(Locale.ROOT), requestId);
                body.put("operation", operationBody(operation)); send(exchange, 200, body); return;
            }
            requireMethod(exchange, settings.methods);
            if (!resource.matches("[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}")) throw new ActionException(404, "not_found", "Action not found");
            String idempotencyKey = singleHeader(exchange, "Idempotency-Key");
            service.authorizeHttpAction(resource, caller, idempotencyKey);
            if (limits != null) limits.action(resource);
            allowed.increment();
            String length = singleHeader(exchange, "Content-Length");
            if (length != null) {
                try { if (Long.parseLong(length) < 0 || Long.parseLong(length) > settings.maxBodyBytes) throw new NumberFormatException(); }
                catch (NumberFormatException e) { throw new ActionException(400, "body_too_large", "Request body exceeds the configured limit"); }
            }
            byte[] bytes = exchange.getRequestBody().readNBytes(settings.maxBodyBytes + 1);
            if (bytes.length > settings.maxBodyBytes) throw new ActionException(400, "body_too_large", "Request body exceeds the configured limit");
            String contentType = singleHeader(exchange, "Content-Type");
            if (bytes.length > 0 && (contentType == null || !contentType.split(";", 2)[0].trim().equalsIgnoreCase("application/json")))
                throw new ActionException(400, "invalid_content_type", "Use Content-Type: application/json");
            Map<String, Object> payload;
            try { payload = Json.object(StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()); }
            catch (IllegalArgumentException | java.nio.charset.CharacterCodingException e) { throw new ActionException(400, "invalid_json", "Expected a valid UTF-8 JSON object"); }
            // Validate all request headers before reserving or dispatching any side effect.
            String prefer = singleHeader(exchange, "Prefer");
            Submission submission = service.submit(resource, payload, caller, idempotencyKey, requestId, address, limits != null);
            Map<String, Object> body = envelope("accepted", requestId);
            body.put("operation_id", submission.operationId().toString()); body.put("operation_request_id", submission.requestId().toString()); body.put("replayed", submission.replayed());
            exchange.getResponseHeaders().set("Location", prefix + "operations/" + submission.operationId());
            OperationStatus currentOperation = service.getOperation(submission.operationId()).orElse(null);
            if (currentOperation != null && currentOperation.state().waiting()) {
                body.put("state", currentOperation.state());
                send(exchange, 202, body);
                return;
            }
            boolean async = service.getAction(resource).map(ActionDefinition::asynchronous).orElse(true)
                    || "respond-async".equalsIgnoreCase(prefer);
            if (async && !submission.completion().isDone()) { accepted(exchange, body, submission.operationId()); return; }
            try {
                ActionResult result = submission.completion().get(settings.timeoutSeconds, TimeUnit.SECONDS);
                body.put("status", result.successful() ? "success" : "error"); body.put("result", result);
                if (service.deferredDetails(submission.operationId()).isPresent()) {
                    service.getOperation(submission.operationId()).ifPresent(operation -> body.put("state", operation.state()));
                }
                send(exchange, result.successful() ? 200 : 500, body);
            } catch (TimeoutException e) { accepted(exchange, body, submission.operationId()); }
        } catch (ActionException e) {
            Map<String, Object> body = envelope("error", requestId); body.put("code", e.code()); body.put("message", e.getMessage());
            if (e.code().equals("ip_forbidden")) blocked.increment();
            if (e.httpStatus() == 429) {
                if (e.code().equals("rate_limited")) limited.increment();
                long retry = e.retryAfter() > 0 ? e.retryAfter() : 1;
                exchange.getResponseHeaders().set("Retry-After", Long.toString(retry));
                body.put("retry_after", retry);
            }
            send(exchange, e.httpStatus(), body);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            Map<String, Object> body = envelope("error", requestId); body.put("code", "server_error"); body.put("message", "Unable to complete request");
            send(exchange, 500, body);
        } finally {
            if (deadline != null) deadline.cancel(false);
            active.decrementAndGet();
            exchange.close();
        }
    }
    private void accepted(HttpExchange exchange, Map<String, Object> body, UUID operation) throws IOException {
        service.getOperation(operation).ifPresent(status -> body.put("state", status.state()));
        send(exchange, 202, body);
    }
    private static String singleHeader(HttpExchange exchange, String name) {
        List<String> values = exchange.getRequestHeaders().get(name);
        if (values == null) return null;
        if (values.size() != 1) throw new ActionException(400, "duplicate_header", "Duplicate request header");
        return values.get(0);
    }
    private static void requireMethod(HttpExchange exchange, Set<String> allowed) {
        if (!allowed.contains(exchange.getRequestMethod())) {
            exchange.getResponseHeaders().set("Allow", String.join(", ", new TreeSet<>(allowed)));
            throw new ActionException(405, "method_not_allowed", "Method is not allowed on this endpoint");
        }
    }
    private Map<String, Object> envelope(String status, UUID requestId) {
        Map<String, Object> body = new LinkedHashMap<>(); body.put("status", status); body.put("request_id", requestId.toString()); body.put("server_id", info.id()); return body;
    }
    private Map<String, Object> operationBody(OperationStatus o) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("id", o.id()); map.put("action", o.action()); map.put("created_at", o.createdAt()); map.put("completed_at", o.completedAt());
        map.put("state", o.state()); map.put("result", o.result()); map.put("initiator", o.initiator()); map.put("request_id", o.requestId());
        map.put("server_id", o.serverId() == null ? info.id() : o.serverId());
        map.put("updated_at", o.updatedAt());
        map.put("waiting_reason", o.waitingReason());
        map.put("expires_at", o.expiresAt());
        return map;
    }
    private static void send(HttpExchange exchange, int code, Map<String, Object> body) throws IOException {
        JsonObject wire = Json.GSON.toJsonTree(body).getAsJsonObject();
        if (body.get("operation") instanceof Map<?, ?> operation && operation.get("expires_at") == null) {
            wire.getAsJsonObject("operation").add("expires_at", JsonNull.INSTANCE);
        }
        byte[] bytes = HTTP_JSON.toJson(wire).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("X-Request-ID", String.valueOf(body.get("request_id")));
        exchange.sendResponseHeaders(code, bytes.length);
        exchange.getResponseBody().write(bytes);
    }
    @Override public void close() { server.stop(0); executor.shutdownNow(); timer.shutdownNow(); }
}
