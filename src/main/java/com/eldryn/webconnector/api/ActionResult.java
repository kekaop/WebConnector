package com.eldryn.webconnector.api;

import java.util.UUID;

/** A safe, public result. Do not put secrets or exception messages in results. */
public record ActionResult(boolean successful, String code, String message, String confirmation, UUID operationId) {
    public ActionResult(boolean successful, String code, String message) { this(successful, code, message, null, null); }
    public static ActionResult success() { return new ActionResult(true, "success", "Completed"); }
    public static ActionResult commandDispatch() { return new ActionResult(true, "success", "Completed", "command_dispatch", null); }
    public static ActionResult verified() { return new ActionResult(true, "success", "Verified by the action handler", "verified_handler", null); }
    public static ActionResult deferred(UUID operationId) { return new ActionResult(false, "deferred", "Accepted for deferred execution", null, operationId); }
    public static ActionResult failure(String code, String message) { return new ActionResult(false, code, message); }
}
