package com.prototype.vulnwatch.service;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** A suppression rule condition keys on ownership or assignee identity (MVP 6.14 and 8.5): 400. */
public class SuppressionRuleOwnershipPredicateException extends ResponseStatusException {
    private final String fieldKey;

    public SuppressionRuleOwnershipPredicateException(String fieldKey) {
        super(HttpStatus.BAD_REQUEST,
                "Suppression rules cannot use the ownership field " + fieldKey + ". Ownership is not a suppression predicate.");
        this.fieldKey = fieldKey;
    }

    public String getFieldKey() {
        return fieldKey;
    }
}
