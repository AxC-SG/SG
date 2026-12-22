package com.prototype.vulnwatch.service;

import org.springframework.http.HttpStatus;

/** A pipeline-facing ingest failure carrying a stable machine-readable code. */
public class BomIngestException extends RuntimeException {
    private final HttpStatus status;
    private final String code;
    private final java.util.List<java.util.Map<String, String>> issues;

    public BomIngestException(HttpStatus status, String code, String message) {
        this(status, code, message, java.util.List.of());
    }

    public BomIngestException(HttpStatus status, String code, String message,
            java.util.List<java.util.Map<String, String>> issues) {
        super(message);
        this.status = status;
        this.code = code;
        this.issues = java.util.List.copyOf(issues);
    }

    /** Field-level validation issues ({@code path}, {@code message}); empty for other failures. */
    public java.util.List<java.util.Map<String, String>> issues() {
        return issues;
    }

    public HttpStatus status() {
        return status;
    }

    public String code() {
        return code;
    }
}
