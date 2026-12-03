package com.eldryn.webconnector.api;

/** Expected rejection; message is safe to return to clients. */
public final class ActionException extends RuntimeException {
    private final int httpStatus;
    private final String code;
    private final long retryAfter;
    public ActionException(int httpStatus, String code, String message) { this(httpStatus, code, message, 0); }
    public ActionException(int httpStatus, String code, String message, long retryAfter) {
        super(message); this.httpStatus = httpStatus; this.code = code; this.retryAfter = retryAfter;
    }
    public int httpStatus() { return httpStatus; }
    public String code() { return code; }
    public long retryAfter() { return retryAfter; }
}
