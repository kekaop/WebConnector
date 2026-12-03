package com.eldryn.webconnector.api;

import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import org.bukkit.World;

/** Obtain via Bukkit ServicesManager. Never shade this API into another plugin. */
public interface WebConnectorAPI {
    Optional<ActionDefinition> getAction(String name);
    Collection<ActionDefinition> getActions();
    default boolean hasAction(String name) { return getAction(name).isPresent(); }
    /** Blocking for ordinary actions. A deferrable action may return an accepted operation ID. */
    ActionResult execute(String action, Map<String, Object> payload);
    CompletableFuture<ActionResult> executeAsync(String action, Map<String, Object> payload);
    UUID submit(String action, Map<String, Object> payload);
    Submission submit(String action, Map<String, Object> payload, Caller caller, String idempotencyKey);
    default CompletableFuture<Submission> submitAsync(String action, Map<String, Object> payload, Caller caller, String idempotencyKey) {
        return CompletableFuture.supplyAsync(() -> submit(action, payload, caller, idempotencyKey));
    }
    /** Completes once configuration, journal recovery, and player history are available. */
    default CompletableFuture<Void> ready() { return CompletableFuture.completedFuture(null); }
    /** Schedule a callback on the owner of the given chunk. Compose the result without waiting on a game thread. */
    default CompletableFuture<Void> runInRegion(World world, int chunkX, int chunkZ, Runnable task) {
        return CompletableFuture.failedFuture(new UnsupportedOperationException("Region scheduling is unavailable"));
    }
    default boolean isRegionThreaded() { return false; }
    Optional<OperationStatus> getOperation(UUID id);
    Collection<OperationStatus> getOperations();
    /** Java plugins are trusted. Use an explicit caller when acting on behalf of an HTTP key. */
    default CompletableFuture<OperationStatus> cancelOperation(UUID id, Caller caller) { throw new UnsupportedOperationException(); }
    default Collection<OperationStatus> getPendingOperations(Caller caller) { throw new UnsupportedOperationException(); }
    default PlayerState getPlayerState(String name) { throw new UnsupportedOperationException(); }
    default PlayerState getPlayerState(UUID id) { throw new UnsupportedOperationException(); }
    default Runnable onOperationChanged(Consumer<OperationStatus> listener) { throw new UnsupportedOperationException(); }
    void registerAction(ActionDefinition definition);
    boolean unregisterAction(String name);
    void publishEvent(String eventType, Map<String, Object> payload);
}
