package com.prototype.vulnwatch.aisecurity.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import com.prototype.vulnwatch.service.TenantService;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/** Runs an exact rule version beside the live one for named test tenants, without findings or distribution changes. */
@Service
public class AiGridRulePreviewService {
    private final NamedParameterJdbcTemplate jdbc;
    private final TenantService tenants;
    private final TenantSchemaExecutionService tenantExecution;
    private final ObjectMapper mapper;

    public AiGridRulePreviewService(NamedParameterJdbcTemplate jdbc, TenantService tenants,
                                    TenantSchemaExecutionService tenantExecution, ObjectMapper mapper) {
        this.jdbc = jdbc;
        this.tenants = tenants;
        this.tenantExecution = tenantExecution;
        this.mapper = mapper;
    }

    public Preview start(String policyId, StartCommand command, String actor) {
        if (AiRuntimeScope.runtimePolicy(policyId, null)) AiRuntimeScope.requireInScope();
        if (command == null || blank(command.version()) || blank(command.note())
                || command.targetTenantIds() == null || command.targetTenantIds().isEmpty()) {
            throw error(HttpStatus.BAD_REQUEST, "version, note and at least one test tenant are required");
        }
        List<UUID> targets = command.targetTenantIds();
        if (new LinkedHashSet<>(targets).size() != targets.size()) {
            throw error(HttpStatus.BAD_REQUEST, "Test tenants contain duplicates");
        }
        for (UUID target : targets) {
            if (!"ACTIVE".equals(tenants.requireTenantUuid(target).getStatus())) {
                throw error(HttpStatus.CONFLICT, "Test tenants contain an inactive tenant");
            }
        }
        return TenantContext.runAsPlatform(() -> {
            Map<String, String> rule = jdbc.query("""
                    select lifecycle, coalesce(evaluation_mode,'') mode, coalesce(package_digest,'') digest
                      from platform.ai_grid_policy_versions where policy_id=:policyId and version=:version
                    """, Map.of("policyId", policyId, "version", command.version()), rs -> rs.next()
                    ? Map.of("lifecycle", rs.getString(1), "mode", rs.getString(2), "digest", rs.getString(3)) : null);
            if (rule == null) throw error(HttpStatus.NOT_FOUND, "Rule version not found");
            if (!List.of("VALIDATED", "APPROVED").contains(rule.get("lifecycle"))) {
                throw error(HttpStatus.CONFLICT, "Only a VALIDATED or APPROVED rule version can be previewed");
            }
            if (rule.get("digest").isEmpty()) throw error(HttpStatus.CONFLICT, "Rule version has no package digest");
            if ("CORRELATION_PATH".equals(rule.get("mode")) || rule.get("mode").startsWith("RUNTIME_")) {
                throw error(HttpStatus.CONFLICT, "This kind of rule cannot be previewed");
            }
            UUID id = UUID.randomUUID();
            try {
                jdbc.update("""
                        insert into platform.ai_grid_policy_previews
                            (id,policy_id,policy_version,package_digest,target_tenant_ids_json,parameters_json,note,started_by)
                        values (:id,:policyId,:version,:digest,cast(:targets as jsonb),cast(:parameters as jsonb),:note,:actor)
                        """, new MapSqlParameterSource().addValue("id", id).addValue("policyId", policyId)
                        .addValue("version", command.version()).addValue("digest", rule.get("digest"))
                        .addValue("targets", json(targets))
                        .addValue("parameters", json(command.parameters() == null ? Map.of() : command.parameters()))
                        .addValue("note", command.note().trim()).addValue("actor", actor));
            } catch (DuplicateKeyException ex) {
                throw error(HttpStatus.CONFLICT, "This rule already has an active preview");
            }
            return new Preview(id, policyId, command.version(), targets, command.note().trim());
        });
    }

    public void end(UUID previewId, String actor) {
        int changed = TenantContext.runAsPlatform(() -> jdbc.update("""
                update platform.ai_grid_policy_previews set ended_at=now(), ended_by=:actor
                 where id=:id and ended_at is null
                """, Map.of("id", previewId, "actor", actor)));
        if (changed == 0) throw error(HttpStatus.NOT_FOUND, "Active preview not found");
    }

    /** Preview results for one test tenant, next to the live rule's latest decision for the same resource. */
    public List<Result> results(UUID previewId, UUID tenantId) {
        Boolean targeted = TenantContext.runAsPlatform(() -> jdbc.queryForObject("""
                select exists(select 1 from platform.ai_grid_policy_previews
                               where id=:id and jsonb_exists(target_tenant_ids_json, :tenantId))
                """, Map.of("id", previewId, "tenantId", tenantId.toString()), Boolean.class));
        if (!Boolean.TRUE.equals(targeted)) throw error(HttpStatus.NOT_FOUND, "Preview not found for this tenant");
        Tenant tenant = tenants.requireTenantUuid(tenantId);
        return tenantExecution.run(tenant, () -> jdbc.query("""
                select r.artifact_id, a.name, r.policy_version, r.decision, r.reason_code, r.evaluated_at,
                       live.policy_version live_version, live.decision live_decision
                  from ai_grid_preview_results r
                  left join ai_security_artifacts a on a.id=r.artifact_id
                  left join lateral (select policy_version, decision from ai_grid_assessments l
                                      where l.policy_id=r.policy_id and l.subject_type='ARTIFACT'
                                        and l.subject_id=r.artifact_id
                                      order by l.evaluation_as_of desc, l.id desc limit 1) live on true
                 where r.preview_id=:id order by a.name, r.artifact_id limit 5000
                """, Map.of("id", previewId), (rs, row) -> new Result(rs.getObject(1, UUID.class), rs.getString(2),
                rs.getString(3), rs.getString(4), rs.getString(5), instant(rs.getTimestamp(6)),
                rs.getString(7), rs.getString(8))));
    }

    private String json(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (JsonProcessingException ex) {
            throw new IllegalArgumentException("Unable to serialize test tenants", ex);
        }
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }

    private static Instant instant(Timestamp value) {
        return value == null ? null : value.toInstant();
    }

    private static ResponseStatusException error(HttpStatus status, String message) {
        return new ResponseStatusException(status, message);
    }

    /** Parameters are preview-only values for rule settings, such as approved accounts. */
    public record StartCommand(String version, List<UUID> targetTenantIds, String note, Map<String, Object> parameters) {
        public StartCommand(String version, List<UUID> targetTenantIds, String note) {
            this(version, targetTenantIds, note, Map.of());
        }
    }
    public record Preview(UUID id, String policyId, String version, List<UUID> targetTenantIds, String note) { }
    public record Result(UUID artifactId, String resourceName, String version, String decision, String reasonCode,
                         Instant evaluatedAt, String liveVersion, String liveDecision) { }
}
