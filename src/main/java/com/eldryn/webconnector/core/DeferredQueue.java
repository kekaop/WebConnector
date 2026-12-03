package com.eldryn.webconnector.core;

import com.eldryn.webconnector.api.OperationStatus;
import java.time.Instant;
import java.util.*;

/** Index of nonterminal player-aware operations. Used under the action service lock. */
final class DeferredQueue {
    private record Slot(UUID id, String player, Instant created) { }
    private record Ready(long tick, Slot slot) { }
    private static final Comparator<Slot> FIFO = Comparator.comparing(Slot::created).thenComparing(Slot::id);
    private final Map<UUID, Slot> slots = new HashMap<>();
    private final Map<String, NavigableSet<Slot>> byPlayer = new HashMap<>();
    private final Map<UUID, Ready> readyById = new HashMap<>();
    private final NavigableSet<Ready> ready = new TreeSet<>(Comparator.comparingLong(Ready::tick).thenComparing(Ready::slot, FIFO));

    static String key(String name, UUID uuid) { return uuid != null ? uuid.toString() : PlayerDirectory.normalize(name); }
    static String key(OperationStore.Deferred data) { return key(data.playerName(), data.playerUuid()); }
    int size() { return slots.size(); }
    int size(String player) { return byPlayer.getOrDefault(player, Collections.emptyNavigableSet()).size(); }
    Set<String> players() { return Set.copyOf(byPlayer.keySet()); }
    List<UUID> operations(String player) {
        return byPlayer.getOrDefault(player, Collections.emptyNavigableSet()).stream().map(Slot::id).toList();
    }
    UUID first(String player) {
        NavigableSet<Slot> group = byPlayer.get(player);
        return group == null ? null : group.first().id();
    }
    void add(OperationStatus operation, String player) {
        Slot slot = new Slot(operation.id(), player, Instant.parse(operation.createdAt()));
        NavigableSet<Slot> group = byPlayer.computeIfAbsent(player, ignored -> new TreeSet<>(FIFO));
        if (!group.isEmpty() && FIFO.compare(slot, group.first()) < 0) unschedule(group.first().id());
        group.add(slot);
        slots.put(slot.id(), slot);
    }
    String remove(UUID id) {
        Slot slot = slots.remove(id);
        unschedule(id);
        if (slot == null) return null;
        NavigableSet<Slot> group = byPlayer.get(slot.player());
        group.remove(slot);
        if (group.isEmpty()) byPlayer.remove(slot.player());
        return slot.player();
    }
    void schedule(UUID id, long tick) {
        Slot slot = slots.get(id);
        if (slot == null || !id.equals(first(slot.player()))) return;
        unschedule(id);
        Ready next = new Ready(tick, slot);
        ready.add(next);
        readyById.put(id, next);
    }
    void unschedule(UUID id) {
        Ready previous = readyById.remove(id);
        if (previous != null) ready.remove(previous);
    }
    long nextTick() { return ready.isEmpty() ? Long.MAX_VALUE : ready.first().tick(); }
    UUID poll(long tick) {
        if (ready.isEmpty() || ready.first().tick() > tick) return null;
        UUID id = ready.pollFirst().slot().id();
        readyById.remove(id);
        return id;
    }
}
