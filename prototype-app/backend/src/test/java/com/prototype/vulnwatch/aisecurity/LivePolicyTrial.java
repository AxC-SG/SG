package com.prototype.vulnwatch.aisecurity;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import java.sql.Timestamp;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;

/** Makes one exact policy version live for the length of a test and reads what the real evaluator decided with it. */
public final class LivePolicyTrial {
    private final NamedParameterJdbcTemplate jdbc;
    private final TenantSchemaExecutionService tenantExecution;
    private final Map<UUID, Trial> trials = new HashMap<>();

    public LivePolicyTrial(NamedParameterJdbcTemplate jdbc, TenantSchemaExecutionService tenantExecution) {
        this.jdbc = jdbc;
        this.tenantExecution = tenantExecution;
    }

    public UUID start(Tenant tenant, String policyId, String version, Map<String, Object> settings) {
        UUID id = UUID.randomUUID();
        TenantContext.runAsPlatform(() -> {
            List<String> live = jdbc.queryForList("select version from platform.ai_grid_policy_versions"
                    + " where policy_id=:id and lifecycle='PUBLISHED'", Map.of("id", policyId), String.class);
            Boolean paused = jdbc.queryForObject("select paused from platform.ai_grid_policy_distribution where policy_id=:id",
                    Map.of("id", policyId), Boolean.class);
            trials.put(id, new Trial(tenant, policyId, version, live.isEmpty() ? null : live.get(0),
                    Boolean.TRUE.equals(paused), jdbc.queryForObject("select clock_timestamp()", Map.of(), Timestamp.class)));
            publish(policyId, version, false);
            return null;
        });
        try {
            String json = new ObjectMapper().writeValueAsString(settings);
            tenantExecution.run(tenant, () -> settings.isEmpty() ? clearSettings(policyId) : jdbc.update("""
                    insert into ai_grid_policy_parameters (tenant_id,policy_id,parameters_json,updated_by)
                    values (:tenant,:id,cast(:json as jsonb),'test')
                    on conflict (policy_id) do update set parameters_json=excluded.parameters_json
                    """, Map.of("tenant", tenant.getId(), "id", policyId, "json", json)));
        } catch (com.fasterxml.jackson.core.JsonProcessingException error) {
            throw new IllegalArgumentException(error);
        }
        return id;
    }

    /** Puts back the version and the pause state the test found. */
    public void end(UUID id) {
        Trial trial = trials.remove(id);
        tenantExecution.run(trial.tenant(), () -> clearSettings(trial.policyId()));
        TenantContext.runAsPlatform(() -> {
            publish(trial.policyId(), trial.previousVersion(), trial.previouslyPaused());
            return null;
        });
    }

    /** {@code DECISION|REASON} for each resource of a kind the policy has judged since the trial began. */
    public List<String> results(UUID id, String kindPattern) {
        Trial trial = trials.get(id);
        return tenantExecution.run(trial.tenant(), () -> jdbc.queryForList("""
                select result from (
                    select distinct on (r.subject_id) r.subject_id, r.decision||'|'||r.reason_code result
                      from ai_grid_assessments r join ai_security_artifacts a on a.id=r.subject_id
                     where r.policy_id=:policy and r.policy_version=:version and r.evaluated_at>=:started
                       and a.native_kind like :kind
                     order by r.subject_id, r.evaluated_at desc, r.evaluation_as_of desc) latest
                 order by subject_id
                """, Map.of("policy", trial.policyId(), "version", trial.version(), "started", trial.started(),
                "kind", kindPattern), String.class));
    }

    private int clearSettings(String policyId) {
        return jdbc.update("delete from ai_grid_policy_parameters where policy_id=:id", Map.of("id", policyId));
    }

    private void publish(String policyId, String version, boolean paused) {
        jdbc.update("update platform.ai_grid_policy_versions set lifecycle='DRAFT' where policy_id=:id and lifecycle='PUBLISHED'",
                Map.of("id", policyId));
        if (version != null) jdbc.update("update platform.ai_grid_policy_versions set lifecycle='PUBLISHED',"
                + "published_at=coalesce(published_at,now()) where policy_id=:id and version=:version",
                Map.of("id", policyId, "version", version));
        jdbc.update("update platform.ai_grid_policy_distribution set paused=:paused where policy_id=:id",
                Map.of("id", policyId, "paused", paused));
    }

    private record Trial(Tenant tenant, String policyId, String version, String previousVersion, boolean previouslyPaused,
                         Timestamp started) {}
}
