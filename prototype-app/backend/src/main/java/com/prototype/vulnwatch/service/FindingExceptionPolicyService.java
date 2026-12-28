package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.CbomTenantSettings;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionPolicyRow;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.repo.CbomTenantSettingsRepository;
import com.prototype.vulnwatch.repo.FindingExceptionPolicyRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * One exception policy for every finding kind (Ownership Release 3, B2). A tenant row in finding_exception_policy
 * overrides the built-in default for a (kind, severity); CRYPTO defaults come from cbom_tenant_settings with exactly the
 * rules the CRYPTO-only guard used, and every other kind defaults to 365 days with no request or approver requirement.
 */
@Service
public class FindingExceptionPolicyService {
    private final FindingExceptionPolicyRepository policyRepository;
    private final CbomTenantSettingsRepository settingsRepository;
    private final RequestActorService requestActorService;
    private final Clock clock;

    public record ExceptionPolicy(int maxDays, boolean requestRequired, boolean distinctApprover) { }

    @Autowired
    public FindingExceptionPolicyService(
            FindingExceptionPolicyRepository policyRepository,
            CbomTenantSettingsRepository settingsRepository,
            RequestActorService requestActorService
    ) {
        this(policyRepository, settingsRepository, requestActorService, Clock.systemUTC());
    }

    FindingExceptionPolicyService(
            FindingExceptionPolicyRepository policyRepository,
            CbomTenantSettingsRepository settingsRepository,
            RequestActorService requestActorService,
            Clock clock
    ) {
        this.policyRepository = policyRepository;
        this.settingsRepository = settingsRepository;
        this.requestActorService = requestActorService;
        this.clock = clock;
    }

    public ExceptionPolicy policyFor(Finding finding) {
        String severity = canonicalSeverity(finding);
        CbomTenantSettings settings = isCrypto(finding)
                ? settingsRepository.findById(finding.getTenant().getId()).orElse(null) : null;
        return policyFor(finding, severity, settings);
    }

    /** Checks without a compensating control, so ACCEPTED_RISK is rejected; the canonical writer uses {@link #enforce}. */
    public void check(Finding finding, FindingExceptionType type, Instant until, SuppressionMutationSource source) {
        check(finding, type, until, source, null, true, false);
    }

    /**
     * The canonical writer's boundary check. CRYPTO gets the full rules; any other kind gets only the tenant-row gates
     * (request required, distinct approver), so the type and expiry rules stay with the workflow entry points that
     * validate a user's input and the existing automated callers keep their behaviour.
     */
    public void enforce(Finding finding, FindingExceptionType type, Instant until, SuppressionMutationSource source) {
        check(finding, type, until, source, null, false, true);
    }

    /** Checks a new exception, also requiring a compensating control for ACCEPTED_RISK. */
    public void check(Finding finding, FindingExceptionType type, Instant until, SuppressionMutationSource source,
                      String compensatingControl) {
        check(finding, type, until, source, compensatingControl, true, false);
    }

    private void check(Finding finding, FindingExceptionType type, Instant until, SuppressionMutationSource source,
                       String compensatingControl, boolean controlKnown, boolean gateOnly) {
        if (source == SuppressionMutationSource.LEGACY_V11_CUTOVER) {
            return;
        }
        FindingExceptionType effective = type == null ? FindingExceptionType.DEFERRED : type;
        boolean crypto = isCrypto(finding);
        String severity = canonicalSeverity(finding);
        CbomTenantSettings settings = crypto ? settingsRepository.findById(finding.getTenant().getId()).orElse(null) : null;
        ExceptionPolicy policy = policyFor(finding, severity, settings);
        Instant now = clock.instant();

        boolean strictExpiry = crypto && effective != FindingExceptionType.FALSE_POSITIVE
                || !crypto && (source == SuppressionMutationSource.DIRECT_TENANT_ADMIN
                        || source == SuppressionMutationSource.APPROVED_REQUEST);
        boolean finiteRequired = effective == FindingExceptionType.ACCEPTED_RISK
                || (strictExpiry && effective == FindingExceptionType.DEFERRED);
        boolean skipRules = gateOnly && !crypto;
        if (!skipRules && finiteRequired && (until == null || !until.isAfter(now))) {
            if (crypto) {
                denyCrypto("FINITE_EXPIRY_REQUIRED", "CRYPTO suppressions require a future expiry");
            }
            throw new IllegalArgumentException(effective == FindingExceptionType.ACCEPTED_RISK
                    ? "An accepted risk requires a future expiry" : "A deferral requires a future expiry");
        }
        boolean checkMaximum = !skipRules && until != null && (effective == FindingExceptionType.ACCEPTED_RISK || strictExpiry
                || effective == FindingExceptionType.FALSE_POSITIVE && crypto);
        if (checkMaximum && until.isAfter(now.plus(Duration.ofDays(policy.maxDays())))) {
            if (crypto) {
                denyCrypto("EXPIRY_EXCEEDS_MAXIMUM",
                        "Suppression exceeds the " + severity + " maximum of " + policy.maxDays() + " days");
            }
            throw new IllegalArgumentException(
                    "Exception exceeds the " + severity + " maximum of " + policy.maxDays() + " days");
        }
        if (!skipRules && controlKnown && effective == FindingExceptionType.ACCEPTED_RISK
                && (compensatingControl == null || compensatingControl.isBlank())) {
            throw new IllegalArgumentException("An accepted risk requires a compensating control");
        }
        // Turning a policy off is a decision about the policy, not a request to except one finding.
        boolean copy = !crypto && (source == SuppressionMutationSource.SYSTEM_COPY
                || source == SuppressionMutationSource.POLICY_DISABLED);
        if (policy.requestRequired() && source != SuppressionMutationSource.APPROVED_REQUEST && !copy) {
            if (crypto && isCriticalOrUnknown(severity)) {
                denyCrypto("CRITICAL_REQUIRES_APPROVAL",
                        "Critical or unknown-severity CRYPTO findings require an approved suppression request");
            }
            requestRequired(crypto, "REQUEST_REQUIRED",
                    "Tenant policy requires an approved suppression request for " + severity + " findings");
        }
        if (policy.distinctApprover() && source != SuppressionMutationSource.APPROVED_REQUEST && !copy) {
            requestRequired(crypto, "DISTINCT_APPROVER_REQUIRED", "Tenant policy requires an approved suppression request");
        }
        if (crypto && source == SuppressionMutationSource.DIRECT_TENANT_ADMIN) {
            RequestActor actor = requestActorService.currentActor();
            if (actor == null || !actor.hasRole("TENANT_ADMIN") || !actor.hasDirectTenantMembership()
                    || !finding.getTenant().getId().equals(actor.tenantId())) {
                denyCrypto("DIRECT_TENANT_ADMIN_REQUIRED", "A directly assigned tenant administrator is required");
            }
        }
    }

    public String canonicalSeverity(Finding finding) {
        String value = finding.getSeverityOverride();
        if ((value == null || value.isBlank()) && finding.getVulnerability() != null) {
            value = finding.getVulnerability().getSeverity();
        }
        return value == null || value.isBlank() ? "UNKNOWN" : value.trim().toUpperCase();
    }

    public boolean isCrypto(Finding finding) {
        return finding != null && "CRYPTO".equalsIgnoreCase(finding.getFindingKind());
    }

    private ExceptionPolicy policyFor(Finding finding, String severity, CbomTenantSettings settings) {
        String kind = finding.getFindingKind() == null ? "" : finding.getFindingKind().trim().toUpperCase();
        FindingExceptionPolicyRow row = policyRepository
                .findByTenantIdAndFindingKindAndSeverity(finding.getTenant().getId(), kind, severity).orElse(null);
        if (row != null) {
            return new ExceptionPolicy(row.getMaxDays(), row.isRequestRequired(), row.isDistinctApprover());
        }
        if (isCrypto(finding)) {
            return new ExceptionPolicy(cryptoMaximumDays(severity, settings), isCriticalOrUnknown(severity),
                    settings != null && settings.isRequireDistinctSuppressionApprover());
        }
        return new ExceptionPolicy(365, false, false);
    }

    private static boolean isCriticalOrUnknown(String severity) {
        return "CRITICAL".equals(severity) || "UNKNOWN".equals(severity);
    }

    private static int cryptoMaximumDays(String severity, CbomTenantSettings settings) {
        return switch (severity) {
            case "LOW" -> settings == null ? 365 : settings.getLowSuppressionMaxDays();
            case "MEDIUM" -> settings == null ? 180 : settings.getMediumSuppressionMaxDays();
            case "HIGH" -> settings == null ? 90 : settings.getHighSuppressionMaxDays();
            case "CRITICAL" -> settings == null ? 30 : settings.getCriticalSuppressionMaxDays();
            default -> 30;
        };
    }

    private static void denyCrypto(String code, String message) {
        throw new CryptoSuppressionPolicyException(code, message);
    }

    /** CRYPTO keeps its reason-coded 403; other kinds answer 409, "an approved request is required". */
    private static void requestRequired(boolean crypto, String code, String message) {
        if (crypto) {
            denyCrypto(code, message);
        }
        throw new ExceptionPolicyConflictException(code, message);
    }
}
