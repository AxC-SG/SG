package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.BomIngestionRecord;
import com.prototype.vulnwatch.domain.BomStatus;
import com.prototype.vulnwatch.domain.BomType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.BomIngestionRecordRepository;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Brings one tenant in step with what is live: compares what its CBOMs were last checked with against the live rule
 * package, policy profile, library catalog and the current pauses, and refreshes only what differs. Repeating it changes nothing.
 */
@Service
public class CbomPolicyRefreshService {
    static final String ACTOR = "cbom-policy-refresh";

    /** {@code complete} is false when a limit was reached and the next run continues. */
    public record Outcome(boolean refreshed, int jobsQueued, boolean complete) {
        static final Outcome NOTHING = new Outcome(false, 0, true);
    }

    private final CbomRulePackageService packages;
    private final CbomPolicyCatalog catalog;
    private final PqcPolicyProfileService profiles;
    private final CbomPolicyStateStore states;
    private final CbomRulePauseService pauses;
    private final CbomRuleLifecycleStore lifecycle;
    private final CbomIngestionService ingestion;
    private final CbomReassessmentEnqueuer reassessment;
    private final CbomApplicationReadinessService readiness;
    private final BomIngestionRecordRepository boms;
    private final TenantSchemaExecutionService schemas;
    private final TransactionTemplate transactions;
    private final AuditEventService audit;
    private final ObjectMapper mapper;

    public CbomPolicyRefreshService(CbomRulePackageService packages, CbomPolicyCatalog catalog,
                                    PqcPolicyProfileService profiles, CbomPolicyStateStore states, CbomRulePauseService pauses,
                                    CbomRuleLifecycleStore lifecycle, CbomIngestionService ingestion,
                                    CbomReassessmentEnqueuer reassessment, CbomApplicationReadinessService readiness,
                                    BomIngestionRecordRepository boms,
                                    TenantSchemaExecutionService schemas, TransactionTemplate transactions,
                                    AuditEventService audit, ObjectMapper mapper) {
        this.packages = packages;
        this.catalog = catalog;
        this.profiles = profiles;
        this.states = states;
        this.pauses = pauses;
        this.lifecycle = lifecycle;
        this.ingestion = ingestion;
        this.reassessment = reassessment;
        this.readiness = readiness;
        this.boms = boms;
        this.schemas = schemas;
        this.transactions = transactions;
        this.audit = audit;
        this.mapper = mapper;
    }

    public Outcome refresh(Tenant tenant, int jobLimit) {
        CbomRulePackageRegistry.RulePackage live = packages.live();
        // Most runs find nothing to do, so look before claiming the tenant.
        boolean differs = inTenant(tenant, () -> {
            CbomPolicyStateStore.State state = states.find(tenant.getId()).orElseGet(() -> states.seed(tenant.getId(), live, firstProfileVersions()));
            return !live.digest().equals(state.packageDigest()) || !pauses.fingerprint().equals(state.pausedRules())
                    || !catalog.profileVersions().equals(state.profileVersions()) || catalog.libraryVersion() != state.libraryVersion();
        });
        if (!differs || !inTenant(tenant, () -> states.claim(tenant.getId()))) return Outcome.NOTHING;
        try {
            CbomPolicyStateStore.State state = inTenant(tenant, () -> states.find(tenant.getId()).orElseThrow());
            if (!inTenant(tenant, pauses::fingerprint).equals(state.pausedRules())) inTenant(tenant, () -> applyPauses(tenant));
            boolean profileChanged = inTenant(tenant, () -> !List.of(state.profileVersions().split(",")).contains(selectedProfile(tenant)));
            int queued = 0;
            if (profileChanged || !live.digest().equals(state.packageDigest())) {
                // Each queued assessment evaluates its stored components again with what is live before it records a run.
                queued = reassessment.enqueue(tenant, ACTOR, jobLimit);
                if (queued >= jobLimit) return new Outcome(true, queued, false);
            }
            if (profileChanged || catalog.libraryVersion() != state.libraryVersion()) {
                int recomputed = inTenant(tenant, () -> readiness.recomputeOutdated(tenant, catalog.libraryVersion()));
                if (recomputed >= CbomApplicationReadinessService.RECONCILE_BATCH) return new Outcome(true, queued, false);
            }
            inTenant(tenant, () -> recordVersions(tenant, state, live));
            return new Outcome(true, queued, true);
        } finally {
            inTenant(tenant, () -> { states.release(tenant.getId()); return null; });
        }
    }

    private String selectedProfile(Tenant tenant) {
        PqcPolicyProfileService.Selection selection = profiles.selection(tenant);
        return selection.profileId() + "@" + selection.profileVersion();
    }

    private String firstProfileVersions() {
        return catalog.profiles().stream().map(profile -> profile.id() + "@1").sorted().collect(Collectors.joining(","));
    }

    /** Checks active CBOMs again without the paused rules, as a tenant's own switch does. */
    private int applyPauses(Tenant tenant) {
        lifecycle.lockRulesForChange(tenant.getId());
        // Read before the check: a pause that changes meanwhile differs from what is saved and is picked up by the next run.
        String current = pauses.fingerprint();
        int checked = 0;
        for (BomIngestionRecord bom : boms.findByTenant_IdAndStatus(tenant.getId(), BomStatus.ACTIVE)) {
            if (bom.getBomType() != BomType.CBOM) continue;
            ingestion.reevaluate(tenant, bom);
            checked++;
        }
        states.savePausedRules(tenant.getId(), current);
        return checked;
    }

    private Void recordVersions(Tenant tenant, CbomPolicyStateStore.State before, CbomRulePackageRegistry.RulePackage live) {
        states.saveVersions(tenant.getId(), live, catalog.profileVersions(), catalog.libraryVersion());
        Map<String, Object> changed = new LinkedHashMap<>();
        if (!live.digest().equals(before.packageDigest())) {
            lifecycle.recordHistory(tenant.getId(), live.packageId(), "ROLLOUT_UPGRADE", before.packageVersion(), live.version(), ACTOR,
                    live.releaseNotes(), packages.effective(tenant).parametersJson(), null);
            changed.put("rulePackage", List.of(before.packageVersion(), live.version()));
        }
        if (!catalog.profileVersions().equals(before.profileVersions())) changed.put("profiles", List.of(before.profileVersions(), catalog.profileVersions()));
        if (catalog.libraryVersion() != before.libraryVersion()) changed.put("libraryCatalog", List.of(before.libraryVersion(), catalog.libraryVersion()));
        if (!changed.isEmpty()) audit.record("cbom.policy.updated", "tenant", tenant.getId().toString(), json(changed));
        return null;
    }

    private String json(Object value) {
        try { return mapper.writeValueAsString(value); } catch (Exception e) { throw new IllegalStateException(e); }
    }

    private <T> T inTenant(Tenant tenant, Supplier<T> work) {
        return schemas.run(tenant, () -> transactions.execute(status -> work.get()));
    }
}
