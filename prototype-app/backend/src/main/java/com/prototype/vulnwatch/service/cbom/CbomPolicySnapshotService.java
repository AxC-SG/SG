package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.prototype.vulnwatch.domain.Tenant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/** What a tenant's CBOMs are checked with right now, recorded beside each assessment and readiness result to explain it later. */
@Service
public class CbomPolicySnapshotService {

    /** {@code inputs} is JSON: thresholds, rules that were off or paused, and the tenant's profile and library overrides. */
    public record Snapshot(String rulePackageVersion, String profileId, int profileVersion, int libraryVersion, String inputs) { }

    private final CbomRulePackageService packages;
    private final PqcPolicyProfileService profiles;
    private final CryptoLibraryCatalogService libraries;
    private final CbomPolicyCatalog catalog;
    private final ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    public CbomPolicySnapshotService(CbomRulePackageService packages, PqcPolicyProfileService profiles,
                                     CryptoLibraryCatalogService libraries, CbomPolicyCatalog catalog) {
        this.packages = packages;
        this.profiles = profiles;
        this.libraries = libraries;
        this.catalog = catalog;
    }

    public Snapshot current(Tenant tenant) {
        CbomRiskEngine.RuleContext rules = packages.context(tenant);
        PqcPolicyProfileService.Selection selection = profiles.selection(tenant);
        List<String> paused = packages.pausedRuleIds().stream().filter(rules.disabledRuleIds()::contains).sorted().toList();
        Map<String, Object> inputs = new LinkedHashMap<>();
        inputs.put("parameters", rules.parameters());
        inputs.put("rulesOff", packages.switchedOffRuleIds(tenant));
        inputs.put("rulesPaused", paused);
        inputs.put("profileOverrides", selection.overrides());
        inputs.put("maxEvidenceAgeDays", selection.maxEvidenceAgeDays());
        inputs.put("libraryOverrides", libraries.overrides(tenant));
        try {
            return new Snapshot(rules.rulePackage().version(), selection.profileId(), selection.profileVersion(), catalog.libraryVersion(),
                    mapper.writeValueAsString(inputs));
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
