package com.eldryn.webconnector.api;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.bukkit.entity.Player;

public record ActionContext(String action, Map<String, Object> payload, Caller caller,
                            UUID requestId, UUID operationId, Instant deadline, PlayerState player, Player onlinePlayer) {
    public ActionContext(String action, Map<String, Object> payload, Caller caller,
                         UUID requestId, UUID operationId, Instant deadline, PlayerState player) {
        this(action, payload, caller, requestId, operationId, deadline, player, null);
    }
    public ActionContext(String action, Map<String, Object> payload, Caller caller,
                         UUID requestId, UUID operationId, Instant deadline) {
        this(action, payload, caller, requestId, operationId, deadline, null);
    }
    public ActionContext { payload = Map.copyOf(payload); }
    /** Live reference for a player-thread handler. Use it only in that callback, or reschedule onto its owner. */
    @Override public Player onlinePlayer() { return onlinePlayer; }
    /** Call between side effects in long-running handlers. */
    public void checkDeadline() {
        if (Thread.currentThread().isInterrupted() || !Instant.now().isBefore(deadline))
            throw new IllegalStateException("Action deadline exceeded");
    }
}
