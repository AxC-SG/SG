package com.prototype.vulnwatch.dto;

import java.util.List;
import java.util.UUID;

public record FindingQueueDefinitionResponse(
        UUID id,
        String key,
        String title,
        String description,
        String kind,
        String ownerType,
        boolean editable,
        boolean isDefault,
        long matchingCount,
        FindingsFilter filter,
        FindingSummaryResponse summary,
        /** Advisory codes, e.g. {@code LEGACY_OWNER_FILTER_IGNORED} for a stored queue that still has a free-text owner key. */
        List<String> warnings
) {
    public FindingQueueDefinitionResponse {
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
    }

    public FindingQueueDefinitionResponse(UUID id, String key, String title, String description, String kind, String ownerType,
            boolean editable, boolean isDefault, long matchingCount, FindingsFilter filter, FindingSummaryResponse summary) {
        this(id, key, title, description, kind, ownerType, editable, isDefault, matchingCount, filter, summary, List.of());
    }
}
