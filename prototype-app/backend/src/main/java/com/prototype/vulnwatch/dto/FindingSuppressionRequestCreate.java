package com.prototype.vulnwatch.dto;

import com.prototype.vulnwatch.domain.FindingExceptionType;
import jakarta.validation.constraints.Future;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;

/** A null {@code exceptionType} reads as DEFERRED. */
public record FindingSuppressionRequestCreate(
        @NotBlank String reason,
        @NotBlank String compensatingControl,
        @NotNull @Future Instant proposedSuppressedUntil,
        FindingExceptionType exceptionType
) {
    public FindingSuppressionRequestCreate(String reason, String compensatingControl, Instant proposedSuppressedUntil) {
        this(reason, compensatingControl, proposedSuppressedUntil, null);
    }
}
