package com.prototype.vulnwatch.service;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** A non-CRYPTO exception needs an approved request (409); carries the reason code for audit. */
public class ExceptionPolicyConflictException extends ResponseStatusException {
    private final String reasonCode;

    public ExceptionPolicyConflictException(String reasonCode, String message) {
        super(HttpStatus.CONFLICT, message);
        this.reasonCode = reasonCode;
    }

    public String getReasonCode() {
        return reasonCode;
    }
}
