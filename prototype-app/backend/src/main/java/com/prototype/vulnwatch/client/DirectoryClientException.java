package com.prototype.vulnwatch.client;

/**
 * A failure of a directory provider's HTTP read. The code is stable ({@code UNAUTHORIZED}, {@code FORBIDDEN},
 * {@code RATE_LIMITED}, {@code UNAVAILABLE}, {@code BAD_RESPONSE}, {@code HOST_REJECTED}) and {@link #resetRequired()} says the
 * provider's incremental state is gone. Messages carry status codes and request ids only, never response content.
 */
public class DirectoryClientException extends RuntimeException {

    public static final String UNAUTHORIZED = "UNAUTHORIZED";
    public static final String FORBIDDEN = "FORBIDDEN";
    public static final String RATE_LIMITED = "RATE_LIMITED";
    public static final String UNAVAILABLE = "UNAVAILABLE";
    public static final String BAD_RESPONSE = "BAD_RESPONSE";
    public static final String HOST_REJECTED = "HOST_REJECTED";

    private final String code;
    private final Integer status;
    private final boolean resetRequired;

    public DirectoryClientException(String code, Integer status, String message) {
        this(code, status, message, false);
    }

    private DirectoryClientException(String code, Integer status, String message, boolean resetRequired) {
        super(message, null, false, false);
        this.code = code;
        this.status = status;
        this.resetRequired = resetRequired;
    }

    /** The provider's incremental state is gone (Graph 410 or {@code syncStateNotFound}); the caller restarts as a complete scan. */
    public static DirectoryClientException reset(Integer status, String message) {
        return new DirectoryClientException(UNAVAILABLE, status, message, true);
    }

    public String code() {
        return code;
    }

    public Integer status() {
        return status;
    }

    public boolean resetRequired() {
        return resetRequired;
    }
}
