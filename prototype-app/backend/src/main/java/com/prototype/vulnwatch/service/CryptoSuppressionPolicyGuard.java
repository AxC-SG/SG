package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import java.time.Instant;
import org.springframework.stereotype.Service;

/** Thin delegate kept for existing callers; the rules now live in {@link FindingExceptionPolicyService}. */
@Service
public class CryptoSuppressionPolicyGuard {
    private final FindingExceptionPolicyService policy;

    public CryptoSuppressionPolicyGuard(FindingExceptionPolicyService policy) {
        this.policy = policy;
    }

    public void check(Finding finding, Instant suppressedUntil, SuppressionMutationSource source) {
        if (!isCrypto(finding)) {
            return;
        }
        policy.check(finding, FindingExceptionType.DEFERRED, suppressedUntil, source);
    }

    public int maximumDays(Finding finding) {
        return policy.policyFor(finding).maxDays();
    }

    public String canonicalSeverity(Finding finding) {
        return policy.canonicalSeverity(finding);
    }

    public boolean isCrypto(Finding finding) {
        return policy.isCrypto(finding);
    }
}
