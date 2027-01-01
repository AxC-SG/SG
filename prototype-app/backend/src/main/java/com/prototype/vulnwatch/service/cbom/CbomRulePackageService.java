package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomRuleConfiguration;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.CbomRuleConfigurationRepository;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * What a tenant's CBOMs are checked with: the live rule package, the same for every tenant, with the tenant's own
 * thresholds and PQC profile, and without the rules it switched off or the platform paused.
 */
@Service
public class CbomRulePackageService {
    public static final String PACKAGE_ID = "scoutgrid-baseline";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final CbomRuleConfigurationRepository repository;
    private final CbomRulePackageRegistry registry;
    private CbomRulePauseService pauses;

    public CbomRulePackageService(CbomRuleConfigurationRepository repository, CbomRulePackageRegistry registry) {
        this.repository = repository;
        this.registry = registry;
    }

    @Autowired(required = false)
    public void setPauses(CbomRulePauseService value) { pauses = value; }

    private PqcPolicyProfileService profiles;
    private CbomPolicyCatalog policy;

    /** Without them (minimal contexts) the package's default profile applies. */
    @Autowired(required = false)
    public void setPolicy(PqcPolicyProfileService profiles, CbomPolicyCatalog policy) {
        this.profiles = profiles;
        this.policy = policy;
    }

    public Set<String> pausedRuleIds() { return pauses == null ? Set.of() : pauses.pausedRuleIds(); }

    public CbomRulePackageRegistry.RulePackage live() { return registry.live(PACKAGE_ID); }

    public EffectivePackage effective(Tenant tenant) {
        CbomRulePackageRegistry.RulePackage live = live();
        return new EffectivePackage(live.packageId(), live.version(), live.digest(), live.evaluatorVersion(),
                repository.findById(tenant.getId()).map(CbomRuleConfiguration::getParametersJson).orElse("{}"));
    }

    /**
     * The tenant's rule thresholds: the package's defaults overlaid with the tenant's stored
     * parameters, each kept inside the package's hard bounds. Out-of-bounds or unknown stored
     * values are ignored rather than trusted.
     */
    public CbomRiskEngine.RuleParameters parameters(Tenant tenant) {
        return parameters(live(), repository.findById(tenant.getId()).orElse(null));
    }

    private static CbomRiskEngine.RuleParameters parameters(CbomRulePackageRegistry.RulePackage pkg, CbomRuleConfiguration config) {
        Map<String, Integer> values = pkg.defaults();
        if (config != null && config.getParametersJson() != null) {
            try {
                Map<String, Integer> stored = MAPPER.readValue(config.getParametersJson(), new TypeReference<Map<String, Integer>>() { });
                stored.forEach((name, value) -> {
                    var bounds = pkg.parameters().get(name);
                    if (bounds != null && value != null && value >= bounds.min() && value <= bounds.max()) values.put(name, value);
                });
            } catch (Exception invalid) {
                // Stored JSON that cannot be read leaves the package defaults in force.
            }
        }
        return CbomRiskEngine.RuleParameters.from(values);
    }

    /** What the engine evaluates this tenant with. */
    public CbomRiskEngine.RuleContext context(Tenant tenant) {
        CbomRuleConfiguration config = repository.findById(tenant.getId()).orElse(null);
        CbomRulePackageRegistry.RulePackage pkg = live();
        Set<String> notRunning = new LinkedHashSet<>(switchedOff(config));
        notRunning.addAll(pausedRuleIds());
        notRunning.removeIf(id -> pkg.rule(id).isEmpty());
        return new CbomRiskEngine.RuleContext(parameters(pkg, config), pkg, notRunning,
                profiles == null ? null : profiles.selection(tenant).profileId(), policy == null ? null : policy.frameworks());
    }

    /** The rules the tenant itself switched off, without the ones the platform paused. */
    public List<String> switchedOffRuleIds(Tenant tenant) {
        return switchedOff(repository.findById(tenant.getId()).orElse(null)).stream().sorted().toList();
    }

    private static List<String> switchedOff(CbomRuleConfiguration config) {
        return config == null || config.getDisabledRuleIds() == null ? List.of() : List.of(config.getDisabledRuleIds());
    }

    public record EffectivePackage(String id, String version, String digest, String evaluatorVersion, String parametersJson) { }
}
