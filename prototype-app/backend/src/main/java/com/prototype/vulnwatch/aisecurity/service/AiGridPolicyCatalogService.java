package com.prototype.vulnwatch.aisecurity.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.TenantContext;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/** Platform view of the AI policy catalog, plus the one platform control: pause a policy for every tenant. */
@Service
public class AiGridPolicyCatalogService {
    private static final int MAX_REASON = 500;

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final AuditEventService audit;

    public AiGridPolicyCatalogService(NamedParameterJdbcTemplate jdbc, ObjectMapper mapper, AuditEventService audit) {
        this.jdbc = jdbc;
        this.mapper = mapper;
        this.audit = audit;
    }

    /** One row per policy: its live version, or its newest version when none is live. */
    public List<CatalogPolicy> policies() {
        return TenantContext.runAsPlatform(() -> jdbc.query(CATALOG + " order by p.provider,p.policy_id",
                (rs, row) -> catalogPolicy(rs)));
    }

    private static final String CATALOG = """
            select p.policy_id,p.version,p.name,p.description,p.severity,p.lifecycle,p.catalog_status,d.paused,
                   p.provider,p.evaluation_mode,p.control_objective_id,p.workflow_class,p.published_at,
                   p.artifact_types_json::text artifact_types,p.native_kinds_json::text native_kinds,
                   platform.ai_grid_registered_framework_mappings(p.framework_mappings_json)::text mappings,
                   d.updated_by,d.updated_at,d.change_reason,
                   (select count(*) from platform.ai_grid_policy_versions v where v.policy_id=p.policy_id) version_count
              from platform.ai_grid_policy_distribution d
              join lateral (select v.* from platform.ai_grid_policy_versions v where v.policy_id=d.policy_id
                   order by (v.lifecycle='PUBLISHED') desc,string_to_array(v.version,'.')::int[] desc limit 1) p on true
             where coalesce(p.evaluation_mode,'') not like 'RUNTIME\\_%' and p.policy_id not like 'AGCF-RT-%'
            """;

    private CatalogPolicy catalogPolicy(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new CatalogPolicy(rs.getString("policy_id"), rs.getString("version"), rs.getString("name"),
                rs.getString("description"), rs.getString("severity"), rs.getString("lifecycle"),
                rs.getString("catalog_status"), rs.getBoolean("paused"), rs.getString("provider"),
                rs.getString("evaluation_mode"), rs.getString("control_objective_id"), rs.getString("workflow_class"),
                rs.getTimestamp("published_at") == null ? null : rs.getTimestamp("published_at").toInstant(),
                tree(rs.getString("artifact_types")), tree(rs.getString("native_kinds")), tree(rs.getString("mappings")),
                rs.getString("updated_by"), rs.getTimestamp("updated_at").toInstant(), rs.getString("change_reason"),
                rs.getInt("version_count"));
    }

    public List<PolicyVersion> versions(String policyId) {
        return TenantContext.runAsPlatform(() -> jdbc.query("""
                select version,lifecycle,catalog_status,published_at,created_at,release_notes,package_digest
                  from platform.ai_grid_policy_versions where policy_id=:id
                 order by string_to_array(version,'.')::int[] desc
                """, Map.of("id", policyId), (rs, row) -> new PolicyVersion(rs.getString(1), rs.getString(2),
                rs.getString(3), rs.getTimestamp(4) == null ? null : rs.getTimestamp(4).toInstant(),
                rs.getTimestamp(5).toInstant(), rs.getString(6), rs.getString(7))));
    }

    public PolicyDetail detail(String policyId, String version) {
        return TenantContext.runAsPlatform(() -> jdbc.query("""
                select p.policy_id,p.version,p.name,p.description,p.severity,p.lifecycle,p.catalog_status,p.workflow_class,
                       p.control_objective_id,o.name objective,o.security_intent,o.remediation_intent,p.remediation,
                       p.provider,p.evaluation_mode,p.evaluation_definition_json::text definition,
                       p.base_evidence_tiers_json::text tiers,p.required_capabilities_json::text capabilities,
                       p.conditional_capabilities_json::text conditional,p.required_relationships_json::text relationships,
                       p.native_kinds_json::text native_kinds,p.required_facts_json::text facts,
                       p.parameter_definitions_json::text parameters,
                       platform.ai_grid_registered_framework_mappings(p.framework_mappings_json)::text mappings,
                       p.package_digest,p.package_source_ref,p.governance_owner,p.published_at,p.applicability_notes
                  from platform.ai_grid_policy_versions p
                  left join platform.ai_grid_control_objectives o on o.control_objective_id=p.control_objective_id
                 where p.policy_id=:id and p.version=:version
                """, Map.of("id", policyId, "version", version), rs -> {
            if (!rs.next()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "AI policy version not found");
            return new PolicyDetail(rs.getString("policy_id"), rs.getString("version"), rs.getString("name"),
                    rs.getString("description"), rs.getString("severity"), rs.getString("lifecycle"),
                    rs.getString("catalog_status"), rs.getString("workflow_class"), rs.getString("control_objective_id"),
                    rs.getString("objective"), rs.getString("security_intent"), rs.getString("remediation_intent"),
                    rs.getString("remediation"), rs.getString("provider"), rs.getString("evaluation_mode"),
                    tree(rs.getString("definition")), tree(rs.getString("tiers")), tree(rs.getString("capabilities")),
                    tree(rs.getString("conditional")), tree(rs.getString("relationships")), tree(rs.getString("native_kinds")),
                    tree(rs.getString("facts")), tree(rs.getString("parameters")), tree(rs.getString("mappings")),
                    rs.getString("package_digest"), rs.getString("package_source_ref"), rs.getString("governance_owner"),
                    rs.getTimestamp("published_at") == null ? null : rs.getTimestamp("published_at").toInstant(),
                    rs.getString("applicability_notes"));
        }));
    }

    /**
     * Stops or restarts policies for every tenant: all of them, or none when one is unknown. The rollout job then defers or
     * restores their findings in each tenant; nothing else changes, so a tenant's own on/off choice survives a pause. A
     * policy already in the requested state keeps its last change.
     */
    public List<CatalogPolicy> setPaused(List<String> policyIds, boolean paused, String reason, String actor) {
        Set<String> ids = policyIds == null ? Set.of() : new LinkedHashSet<>(policyIds);
        if (ids.isEmpty()) throw new IllegalArgumentException("policyIds is required");
        String why = reason(reason);
        if (select(ids).size() != ids.size()) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "AI policy not found");
        List<String> changed = TenantContext.runAsPlatform(() -> jdbc.queryForList("""
                update platform.ai_grid_policy_distribution
                   set paused=:paused,change_reason=:reason,updated_by=:actor,updated_at=now()
                 where policy_id in (:ids) and paused<>:paused
                returning policy_id
                """, new MapSqlParameterSource().addValue("ids", ids).addValue("paused", paused)
                .addValue("reason", why).addValue("actor", actor), String.class));
        // Audit rows are written in the caller's own context, never under the platform search path.
        String details = mapper.createObjectNode().put("paused", paused).put("reason", why).toString();
        for (String id : changed) audit.record(paused ? "ai_grid.policy.paused" : "ai_grid.policy.resumed",
                "ai_grid_policy", id, details);
        return select(ids);
    }

    private List<CatalogPolicy> select(Set<String> ids) {
        return policies().stream().filter(policy -> ids.contains(policy.policyId())).toList();
    }

    private static String reason(String value) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException("reason is required");
        if (value.trim().length() > MAX_REASON) throw new IllegalArgumentException("reason must be at most " + MAX_REASON + " characters");
        return value.trim();
    }

    private JsonNode tree(String value) {
        try { return mapper.readTree(value == null ? "null" : value); }
        catch (Exception ex) { throw new IllegalStateException("Stored AI policy JSON is invalid", ex); }
    }

    public record CatalogPolicy(String policyId, String version, String name, String description, String severity,
                                String lifecycle, String catalogStatus, boolean paused, String provider,
                                String evaluationMode, String controlObjectiveId, String workflowClass,
                                Instant publishedAt, JsonNode artifactTypes, JsonNode nativeKinds,
                                JsonNode frameworkMappings, String updatedBy, Instant updatedAt,
                                String changeReason, int versionCount) {}
    public record PolicyVersion(String version, String lifecycle, String catalogStatus, Instant publishedAt,
                                Instant createdAt, String releaseNotes, String packageDigest) {}
    public record PolicyDetail(String policyId, String version, String name, String description, String severity,
                               String lifecycle, String catalogStatus, String workflowClass, String controlObjectiveId,
                               String controlObjectiveName, String securityIntent, String remediationIntent,
                               String remediation, String provider, String evaluationMode, JsonNode evaluationDefinition,
                               JsonNode baseEvidenceTiers, JsonNode requiredCapabilities, JsonNode conditionalCapabilities,
                               JsonNode requiredRelationships, JsonNode nativeKinds, JsonNode requiredFacts,
                               JsonNode parameterDefinitions, JsonNode frameworkMappings, String packageDigest,
                               String packageSourceRef, String governanceOwner, Instant publishedAt,
                               String applicabilityNotes) {}
}
