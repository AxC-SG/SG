package com.prototype.vulnwatch.aisecurity.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.service.TenantContext;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;

/** Catalog-only shipping verification. Never consults tenant runtime evidence. */
@Service
public class AiGridPolicyShippingStatusService {
    private static final String BUNDLED = "policy-packages/agcf/%";
    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper mapper;

    public AiGridPolicyShippingStatusService(NamedParameterJdbcTemplate jdbc, ObjectMapper mapper) { this.jdbc = jdbc; this.mapper = mapper; }

    public ShippingStatus status() {
        return TenantContext.runAsPlatform(() -> {
            Map<String, String> expectedDigests = bundledManifest();
            long expected = expectedDigests.size();
            // Historical bundled package versions can remain immutable after a
            // successor is shipped. Count only the manifest's exact policy
            // identities so those retained versions cannot make a complete
            // current catalog look over- or under-installed.
            long installed = expectedDigests.keySet().stream().filter(key -> count("""
                    select count(*) from platform.ai_grid_policy_versions
                     where policy_id=:policyId and version=:version
                    """, Map.of("policyId", key.split("@", 2)[0], "version", key.split("@", 2)[1])) == 1).count();
            long published = count("select count(*) from platform.ai_grid_policy_versions where package_source_ref like :bundled and lifecycle='PUBLISHED'", Map.of("bundled", BUNDLED));
            long distributed = count("""
                    select count(*) from platform.ai_grid_policy_versions p join platform.ai_grid_policy_distribution d on d.policy_id=p.policy_id
                     where p.package_source_ref like :bundled and p.lifecycle='PUBLISHED' and d.available
                       and d.pinned_version=p.version
                    """, Map.of("bundled", BUNDLED));
            long digestMatched = expectedDigests.entrySet().stream().filter(entry -> count("""
                    select count(*) from platform.ai_grid_policy_versions
                     where policy_id=:policyId and version=:version and package_digest=:digest
                    """, Map.of("policyId", entry.getKey().split("@", 2)[0], "version", entry.getKey().split("@", 2)[1],
                    "digest", entry.getValue())) == 1).count();
            long pending = count("select count(*) from platform.ai_grid_policy_rollout_tasks where status in ('PENDING','PROCESSING','WAITING_FOR_SNAPSHOT','FAILED')", Map.of());
            List<String> blockers = new java.util.ArrayList<>();
            if (expected != 69) blockers.add("Expected 69 bundled policies but found " + expected);
            if (installed != expected) blockers.add("Bundled catalog is not fully installed");
            if (digestMatched != expected) blockers.add("One or more bundled package digests are missing or invalid");
            List<String> unreviewed = unreviewedAvailablePolicies();
            if (!unreviewed.isEmpty()) blockers.add(unreviewed.size() + " available rules have no reviewed approval (answer-key run and precision review)");
            List<String> placeholder = placeholderTextPolicies();
            if (!placeholder.isEmpty()) blockers.add(placeholder.size() + " available rules have placeholder control text or no owner");
            return new ShippingStatus(expected, installed, published, distributed, digestMatched, pending, List.copyOf(blockers));
        });
    }

    /**
     * Available rules whose live version has no reviewed approval: an unrevoked APPROVED decision for that exact
     * version and package digest that names an answer-key run. Approvals written by a migration or a compiler name
     * none, so they do not count. Precision is enforced when the approval is made.
     */
    public List<String> unreviewedAvailablePolicies() {
        return TenantContext.runAsPlatform(() -> jdbc.queryForList("""
                select d.policy_id from platform.ai_grid_policy_distribution d
                  join platform.ai_grid_policy_versions p on p.policy_id=d.policy_id
                       and p.lifecycle in ('PUBLISHED','CANARY') and p.version=coalesce(d.pinned_version, p.version)
                 where d.available
                   and not exists (select 1 from platform.ai_grid_policy_release_decisions r
                                    where r.policy_id=p.policy_id and r.policy_version=p.version
                                      and r.decision='APPROVED' and r.revoked_at is null
                                      and r.answer_key_run_id is not null
                                      and r.approved_package_digest=p.package_digest)
                 group by d.policy_id order by d.policy_id
                """, Map.of(), String.class));
    }

    /**
     * Available rules whose live version still has the generated placeholder text (what it checks, why it matters or
     * how to fix it) or names no owner.
     */
    public List<String> placeholderTextPolicies() {
        return TenantContext.runAsPlatform(() -> jdbc.queryForList("""
                select d.policy_id from platform.ai_grid_policy_distribution d
                  join platform.ai_grid_policy_versions p on p.policy_id=d.policy_id
                       and p.lifecycle in ('PUBLISHED','CANARY') and p.version=coalesce(d.pinned_version, p.version)
                  left join platform.ai_grid_control_objectives o on o.control_objective_id=p.control_objective_id
                 where d.available
                   and (nullif(btrim(p.governance_owner), '') is null
                        or p.description like 'Detects when % using only declared evidence.'
                        or p.remediation like 'Correct the provider configuration or relationship and reassess%'
                        or o.control_objective_id is null
                        or o.security_intent like 'Prevent the risk condition described by %'
                        or o.remediation_intent like 'Correct the provider configuration or relationship and reassess%')
                 group by d.policy_id order by d.policy_id
                """, Map.of(), String.class));
    }

    private long count(String sql, Map<String, ?> parameters) {
        Long value = jdbc.queryForObject(sql, parameters, Long.class);
        return value == null ? 0 : value;
    }

    private Map<String, String> bundledManifest() {
        Map<String, String> result = new HashMap<>();
        for (String resource : List.of("ai-grid/phase-1-manifest.json")) {
            try (InputStream input = getClass().getClassLoader().getResourceAsStream(resource)) {
                if (input == null) {
                    throw new IllegalStateException("Bundled AI Grid shipping manifest is missing: " + resource);
                }
                JsonNode policies = mapper.readTree(new InputStreamReader(input, StandardCharsets.UTF_8)).path("policies");
                for (JsonNode policy : policies) result.put(policy.path("policyId").asText() + "@" + policy.path("version").asText(), policy.path("digest").asText());
            } catch (Exception ex) {
                throw new IllegalStateException("Unable to read bundled AI Grid shipping manifest: " + resource, ex);
            }
        }
        return result;
    }

    public record ShippingStatus(long expectedPolicies, long installedPolicies, long publishedPolicies,
                                 long distributedPolicies, long digestMatchedPolicies,
                                 long rolloutPendingTenants, List<String> blockers) {}
}
