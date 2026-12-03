package com.eldryn.webconnector.api;

import java.util.Objects;

/** Player requirements for a single action. A zero expiration permits indefinite waiting. */
public record ExecutionPolicy(String playerParameter, boolean requireOnline, boolean requirePlayedBefore,
                              OnUnavailable onOffline, OnUnavailable onUnknownPlayer,
                              int deferExpirationSeconds, int joinDelayTicks) {
    public enum OnUnavailable { EXECUTE, REJECT, DEFER }

    public ExecutionPolicy {
        Objects.requireNonNull(onOffline);
        Objects.requireNonNull(onUnknownPlayer);
        if (playerParameter == null || !playerParameter.matches("[A-Za-z_][A-Za-z0-9_]{0,63}")) {
            throw new IllegalArgumentException("Execution policy requires a player-parameter");
        }
        if ((!requireOnline && onOffline != OnUnavailable.EXECUTE)
                || (!requirePlayedBefore && onUnknownPlayer != OnUnavailable.EXECUTE)) {
            throw new IllegalArgumentException("Execution policies require their corresponding player requirements");
        }
        if (deferExpirationSeconds < 0 || joinDelayTicks < 0
                || (!canDefer(onOffline, onUnknownPlayer) && (deferExpirationSeconds != 0 || joinDelayTicks != 0))) {
            throw new IllegalArgumentException("Invalid deferred expiration or join delay");
        }
    }

    public boolean canDefer() { return canDefer(onOffline, onUnknownPlayer); }

    private static boolean canDefer(OnUnavailable offline, OnUnavailable unknown) {
        return offline == OnUnavailable.DEFER || unknown == OnUnavailable.DEFER;
    }
}
