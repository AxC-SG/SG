package com.prototype.vulnwatch.dto;

import java.util.List;
import java.util.UUID;

/**
 * {@code rejected} lists the rows a bulk update refused, each with its own HTTP-style status and reason (for example a
 * free-text owner-group change on a canonical finding is 409). A rejected row is untouched: nothing from the request was
 * applied to it.
 */
public record FindingBulkWorkflowResponse(
        int targeted,
        int updated,
        int failed,
        String message,
        List<RowRejection> rejected
) {
    public record RowRejection(UUID findingId, int status, String reason) { }

    public FindingBulkWorkflowResponse(int targeted, int updated, int failed, String message) {
        this(targeted, updated, failed, message, List.of());
    }
}
