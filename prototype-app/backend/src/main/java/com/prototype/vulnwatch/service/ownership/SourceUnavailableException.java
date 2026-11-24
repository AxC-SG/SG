package com.prototype.vulnwatch.service.ownership;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** A 409 with a stable {@code code} the screen can act on, for example {@code PROVIDER_NOT_AVAILABLE}. */
public class SourceUnavailableException extends ResponseStatusException {

    public static final String PROVIDER_NOT_AVAILABLE = "PROVIDER_NOT_AVAILABLE";
    public static final String SOURCE_KIND_DISABLED = "SOURCE_KIND_DISABLED";
    public static final String SOURCE_KIND_PAUSED = "SOURCE_KIND_PAUSED";

    private final String code;

    public SourceUnavailableException(String code, String message) {
        super(HttpStatus.CONFLICT, message);
        this.code = code;
    }

    public String code() {
        return code;
    }
}
