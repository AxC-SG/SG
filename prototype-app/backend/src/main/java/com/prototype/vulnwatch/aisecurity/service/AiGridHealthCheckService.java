package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;

/** Rules that say a resource is not working. They are shown as health and never open a security finding. */
@Service
public class AiGridHealthCheckService {
    /** AGCF-AWS-010 and 027 stay findings: an inactive guardrail or an unsupported model can be a real risk. */
    static final Set<String> RULES = Set.of("AGCF-AWS-003", "AGCF-AWS-018", "AGCF-AWS-019", "AGCF-AWS-029",
            "AGCF-AWS-030", "AGCF-AWS-033", "AGCF-AWS-036", "AGCF-AWS-038", "AGCF-AZR-007", "AGCF-AZR-023", "AGCF-AZR-025");
    private final NamedParameterJdbcTemplate jdbc;
    private final TenantSchemaExecutionService tenantExecution;

    public AiGridHealthCheckService(NamedParameterJdbcTemplate jdbc, TenantSchemaExecutionService tenantExecution) {
        this.jdbc = jdbc;
        this.tenantExecution = tenantExecution;
    }

    /** Resources whose latest health result is a problem. AGCF-AWS-019 judges the wrong resource, so it is left out. */
    public List<HealthProblem> problems(Tenant tenant) {
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select latest.policy_id, p.name, a.id, coalesce(a.name, a.provider_resource_id), a.native_kind,
                       a.provider, a.region, latest.evaluated_at
                  from (select distinct on (policy_id, subject_id) policy_id, subject_id, decision, evaluated_at
                          from ai_grid_assessments where policy_id in (:rules) and subject_type='ARTIFACT'
                         order by policy_id, subject_id, evaluation_as_of desc, id desc) latest
                  join ai_security_artifacts a on a.id=latest.subject_id and a.active
                  join %s p on p.policy_id=latest.policy_id
                 where latest.decision='FAIL' order by 4, 2 limit 500
                """.formatted(AiGridPolicyResolution.versions(":tenantId")),
                Map.of("rules", RULES.stream().filter(rule -> !"AGCF-AWS-019".equals(rule)).toList(),
                        "tenantId", tenant.getId().toString()),
                (rs, row) -> new HealthProblem(rs.getString(1), rs.getString(2), rs.getObject(3, UUID.class),
                        rs.getString(4), rs.getString(5), rs.getString(6), rs.getString(7),
                        rs.getTimestamp(8).toInstant())));
    }

    public record HealthProblem(String policyId, String title, UUID artifactId, String resourceName, String nativeKind,
                                String provider, String region, Instant observedAt) { }
}
