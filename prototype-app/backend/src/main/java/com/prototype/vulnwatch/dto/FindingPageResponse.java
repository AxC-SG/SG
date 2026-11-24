package com.prototype.vulnwatch.dto;

import java.util.List;

public record FindingPageResponse(
        List<FindingResponse> items,
        int page,
        int size,
        long totalItems,
        int totalPages,
        String nextCursor,
        /** Advisory codes for the request, e.g. {@code LEGACY_OWNER_FILTER_IGNORED}; empty when there is nothing to report. */
        List<String> warnings
) {
    public FindingPageResponse {
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
    }

    public FindingPageResponse(List<FindingResponse> items, int page, int size, long totalItems, int totalPages, String nextCursor) {
        this(items, page, size, totalItems, totalPages, nextCursor, List.of());
    }

    public FindingPageResponse withWarnings(List<String> more) {
        return more == null || more.isEmpty() ? this
                : new FindingPageResponse(items, page, size, totalItems, totalPages, nextCursor, more);
    }
}
