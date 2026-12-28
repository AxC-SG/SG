package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import java.time.LocalDate;

/** Shared date-only expiry semantics for inventory widgets and application risk summaries. */
public final class CbomCertificateLifecycle {
    private CbomCertificateLifecycle() { }
    public static boolean isExpired(CbomComponent component, LocalDate todayUtc) {
        // notAfter is stored with day precision: a certificate dated today is not declared past expiry yet.
        return component.isActive() && component.getAssetType() == CbomAssetType.CERTIFICATE
                && component.getNotAfter() != null && component.getNotAfter().isBefore(todayUtc);
    }
}
