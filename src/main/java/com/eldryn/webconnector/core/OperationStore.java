package com.eldryn.webconnector.core;

import com.eldryn.webconnector.api.*;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.channels.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;

/** Durable reservations and player-waiting states share one journal. */
public final class OperationStore implements AutoCloseable {
    public record Deferred(String payloadJson, String playerName, UUID playerUuid, boolean uuidParameter,
                           ExecutionPolicy policy, String definition, Caller caller, String clientAddress,
                           Map<String, Parameter> schema, Map<String, String> aliases, String permission) {
        Deferred withPlayer(UUID uuid) {
            return new Deferred(payloadJson, playerName, uuid, uuidParameter, policy, definition, caller, clientAddress, schema, aliases, permission);
        }
    }
    public record Entry(OperationStatus operation, String identity, String fingerprint, Deferred deferred) {
        public Entry(OperationStatus operation, String identity, String fingerprint) { this(operation, identity, fingerprint, null); }
    }
    private final Path directory;
    private final int capacity;
    private final Map<UUID, Entry> entries = new ConcurrentHashMap<>();
    private final Map<String, UUID> identities = new HashMap<>();
    private final FileChannel lockChannel;
    private final FileLock lock;
    public OperationStore(Path directory, int capacity) throws IOException {
        this(directory, capacity, () -> false);
    }
    public OperationStore(Path directory, int capacity, BooleanSupplier cancelled) throws IOException {
        this.directory = directory; this.capacity = capacity;
        Files.createDirectories(directory);
        lockChannel = FileChannel.open(directory.resolve("store.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
        FileLock acquired;
        try { acquired = lockChannel.tryLock(); } catch (RuntimeException | IOException e) { lockChannel.close(); throw new IOException("Operation store is locked", e); }
        if (acquired == null) { lockChannel.close(); throw new IOException("Operation store is locked"); }
        lock = acquired;
        try (var files = Files.newDirectoryStream(directory, "*.json")) {
            for (Path file : files) {
                if (cancelled.getAsBoolean()) throw new IOException("Journal recovery cancelled");
                if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) throw new IOException("Invalid operation journal file");
                Entry entry;
                try { entry = Json.GSON.fromJson(Files.readString(file), Entry.class); }
                catch (RuntimeException e) { throw new IOException("Invalid operation journal; restore it before starting", e); }
                if (entry == null || entry.operation == null || entry.operation.id() == null || entry.operation.state() == null
                        || entry.operation.action() == null || entry.operation.initiator() == null || entry.operation.requestId() == null
                        || entry.operation.createdAt() == null || entry.fingerprint == null
                        || (entry.operation.terminal() && (entry.operation.result() == null || entry.operation.completedAt() == null))
                        || !file.getFileName().toString().equals(entry.operation.id() + ".json"))
                    throw new IOException("Invalid operation journal");
                if (entry.operation.state().waiting() && entry.deferred == null) throw new IOException("Waiting operation has no player metadata");
                if (entry.deferred != null) {
                    validateDeferred(entry.deferred);
                    Instant.parse(entry.operation.createdAt());
                    if (entry.operation.expiresAt() != null) Instant.parse(entry.operation.expiresAt());
                }
                if (!entry.operation.terminal() && (entry.deferred == null || entry.operation.state() == OperationStatus.State.RUNNING)) {
                    OperationStatus o = entry.operation;
                    String now = Instant.now().toString();
                    entry = new Entry(new OperationStatus(o.id(), o.action(), o.createdAt(), now, OperationStatus.State.FAILED,
                            ActionResult.failure("interrupted", "Server stopped; outcome may be partial. Reconcile before any new request."),
                            o.initiator(), o.requestId(), now, null, o.expiresAt(), o.serverId()), entry.identity, entry.fingerprint, entry.deferred);
                    write(entry);
                }
                entries.put(entry.operation.id(), entry);
                if (entry.identity != null && identities.put(entry.identity, entry.operation.id()) != null) throw new IOException("Duplicate operation identity");
            }
        } catch (Exception e) { close(); throw e instanceof IOException io ? io : new IOException("Cannot read operation store", e); }
    }
    private static void validateDeferred(Deferred data) throws IOException {
        if (data.policy == null || data.definition == null || data.caller == null || data.payloadJson == null
                || data.schema == null || data.aliases == null || data.permission == null
                || (data.uuidParameter ? data.playerUuid == null : data.playerName == null)) {
            throw new IOException("Invalid deferred operation metadata");
        }
        Json.object(data.payloadJson);
    }
    public synchronized Optional<Entry> byIdentity(String identity) {
        UUID id = identities.get(identity);
        return id == null ? Optional.empty() : entry(id);
    }
    public Optional<Entry> entry(UUID id) { return id == null ? Optional.empty() : Optional.ofNullable(entries.get(id)); }
    public Optional<OperationStatus> get(UUID id) { return entry(id).map(Entry::operation); }
    public Collection<OperationStatus> all() { return entries.values().stream().map(Entry::operation).toList(); }
    public synchronized void reserve(Entry entry) throws IOException {
        if (entries.size() >= capacity) {
            Optional<Entry> victim = entries.values().stream().filter(e -> e.identity == null && e.operation.terminal())
                    .min(Comparator.comparing(e -> e.operation.createdAt()));
            if (victim.isEmpty()) throw new ActionException(429, "journal_full", "Operation journal is full; administrator maintenance is required");
            Files.delete(directory.resolve(victim.get().operation.id() + ".json"));
            entries.remove(victim.get().operation.id());
        }
        write(entry); entries.put(entry.operation.id(), entry);
        if (entry.identity != null) identities.put(entry.identity, entry.operation.id());
    }
    public synchronized void update(OperationStatus operation) throws IOException {
        Entry previous = entries.get(operation.id());
        update(operation, previous.deferred);
    }
    public synchronized void update(OperationStatus operation, Deferred deferred) throws IOException {
        Entry previous = entries.get(operation.id());
        Entry next = new Entry(operation, previous.identity, previous.fingerprint, deferred);
        write(next); entries.put(operation.id(), next);
    }
    private void write(Entry entry) throws IOException {
        Path target = directory.resolve(entry.operation.id() + ".json");
        Path temporary = Files.createTempFile(directory, "operation-", ".tmp");
        byte[] bytes = Json.GSON.toJson(entry).getBytes(StandardCharsets.UTF_8);
        try {
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
    @Override public void close() throws IOException { lock.release(); lockChannel.close(); }
}
