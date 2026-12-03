package com.eldryn.webconnector.api;

import java.util.UUID;

/** A local server snapshot. The UUID is absent for an unconfirmed nickname. */
public record PlayerState(State state, String name, UUID uuid) {
    public enum State { ONLINE, OFFLINE, NEVER_JOINED }
}
