package com.prototype.vulnwatch.dto;

import com.prototype.vulnwatch.domain.FindingExceptionType;
import jakarta.validation.constraints.Future;
import jakarta.validation.constraints.NotBlank;
import java.time.Instant;

/** A null {@code exceptionType} reads as DEFERRED. A null expiry is allowed only where the policy allows it (FALSE_POSITIVE). */
public record FindingSuppressionRequestCreate(
        @NotBlank String reason,
        /** Required only for ACCEPTED_RISK; the policy check rejects an accepted risk without one. */
        String compensatingControl,
        @Future Instant proposedSuppressedUntil,
        FindingExceptionType exceptionType
) {
    public FindingSuppressionRequestCreate(String reason, String compensatingControl, Instant proposedSuppressedUntil) {
        this(reason, compensatingControl, proposedSuppressedUntil, null);
    }
}
