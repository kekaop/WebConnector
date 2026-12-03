package com.eldryn.webconnector.api;

import java.util.UUID;

/** Operation timestamps are ISO-8601 UTC strings. */
public record OperationStatus(UUID id, String action, String createdAt, String completedAt,
                              State state, ActionResult result, String initiator, UUID requestId,
                              String updatedAt, String waitingReason, String expiresAt, String serverId) {
    public OperationStatus(UUID id, String action, String createdAt, String completedAt,
                           State state, ActionResult result, String initiator, UUID requestId) {
        this(id, action, createdAt, completedAt, state, result, initiator, requestId,
                completedAt == null ? createdAt : completedAt, null, null, null);
    }
    public enum State {
        QUEUED, RUNNING, COMPLETED, FAILED, CANCELLED, WAITING_FIRST_JOIN, WAITING_PLAYER, EXPIRED;

        public boolean waiting() { return this == WAITING_FIRST_JOIN || this == WAITING_PLAYER; }
        public boolean terminal() { return this == COMPLETED || this == FAILED || this == CANCELLED || this == EXPIRED; }
    }
    public boolean terminal() { return state.terminal(); }
    public String updatedAt() { return updatedAt != null ? updatedAt : completedAt != null ? completedAt : createdAt; }
}
