package com.prototype.vulnwatch.service.cbom;

import java.io.IOException;
import java.util.List;

/** A CBOM document rejected by validation. Carries every issue found, each with a JSON pointer. */
public class CbomValidationException extends IOException {

    private final List<CbomSchemaValidator.Issue> issues;

    public CbomValidationException(List<CbomSchemaValidator.Issue> issues) {
        super(summary(issues));
        this.issues = List.copyOf(issues);
    }

    public List<CbomSchemaValidator.Issue> issues() {
        return issues;
    }

    private static String summary(List<CbomSchemaValidator.Issue> issues) {
        if (issues.isEmpty()) {
            return "CBOM document is invalid";
        }
        CbomSchemaValidator.Issue first = issues.get(0);
        return "CBOM document is invalid: " + first.path() + " " + first.message()
                + (issues.size() > 1 ? " (and " + (issues.size() - 1) + " more)" : "");
    }
}
