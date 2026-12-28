package com.prototype.vulnwatch.aisecurity.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.policy.AiGridPredicateEngine;
import com.prototype.vulnwatch.service.BackgroundTaskExecutionPolicy;
import com.prototype.vulnwatch.service.TenantContext;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Loads the policy catalog that ships in this build (ai-grid/policy-catalog.json) into the database when a worker
 * starts, and makes the highest allowed version of each policy live. Drafts are live only where
 * app.ai-security.grid.include-draft-policies is on. A stored version never changes: a build whose package differs from the
 * stored one is refused as a whole and the database keeps the catalog it had.
 */
@Service
public class AiGridCatalogSync {
    private static final Logger LOG = LoggerFactory.getLogger(AiGridCatalogSync.class);
    static final String RESOURCE = "ai-grid/policy-catalog.json";

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final AiGridPredicateEngine predicates;
    private final TransactionTemplate transactions;
    private final BackgroundTaskExecutionPolicy backgroundTasks;
    private final boolean includeDrafts;

    @Autowired
    public AiGridCatalogSync(NamedParameterJdbcTemplate jdbc, ObjectMapper mapper, AiGridPredicateEngine predicates,
                             PlatformTransactionManager transactionManager, BackgroundTaskExecutionPolicy backgroundTasks,
                             @Value("${app.ai-security.grid.include-draft-policies:false}") boolean includeDrafts) {
        this.jdbc = jdbc;
        this.mapper = mapper;
        this.predicates = predicates;
        this.transactions = new TransactionTemplate(transactionManager);
        this.backgroundTasks = backgroundTasks;
        this.includeDrafts = includeDrafts;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void syncOnStartup() {
        if (!backgroundTasks.allowsBackgroundTask("ai-grid.catalog-sync")) return;
        try {
            Result result = sync(bundled(), includeDrafts);
            LOG.info("ai_grid_catalog_sync outcome=ok inserted={} live_changes={} live={} drafts={}",
                    result.inserted(), result.lifecycleChanges(), result.live(), includeDrafts);
        } catch (RuntimeException error) {
            // The previous catalog stays in force, so a bad package never stops the worker or the other policies.
            LOG.error("ai_grid_catalog_sync outcome=refused reason={}", error.getMessage(), error);
        }
    }

    public List<CatalogEntry> bundled() {
        try (var input = new ClassPathResource(RESOURCE).getInputStream()) {
            List<CatalogEntry> entries = new ArrayList<>();
            for (JsonNode node : mapper.readTree(input).path("policies")) entries.add(new CatalogEntry(
                    node.path("policyId").asText(), node.path("version").asText(), node.path("digest").asText(),
                    node.path("status").asText(), node.path("severity").asText(), node.path("reasonCode").asText(),
                    node.path("releaseNotes").asText(null), node.path("package")));
            return entries;
        } catch (IOException error) {
            throw new IllegalStateException("The bundled AI policy catalog cannot be read", error);
        }
    }

    /** All or nothing, and a repeat changes nothing. */
    public Result sync(List<CatalogEntry> entries, boolean drafts) {
        return TenantContext.runAsPlatform(() -> transactions.execute(status -> {
            jdbc.query("select pg_advisory_xact_lock(hashtextextended('ai-grid-catalog-sync',0))", rs -> null);
            Map<String, Stored> stored = new HashMap<>();
            jdbc.query("select policy_id,version,package_digest,lifecycle,catalog_status from platform.ai_grid_policy_versions",
                    rs -> {
                        stored.put(rs.getString(1) + "@" + rs.getString(2),
                                new Stored(rs.getString(3), rs.getString(4), rs.getString(5)));
                    });
            int inserted = 0;
            for (CatalogEntry entry : entries) {
                Stored existing = stored.get(entry.key());
                if (existing == null) {
                    insert(entry);
                    inserted++;
                } else if (!entry.digest().equals(existing.digest())) {
                    throw new IllegalStateException("AI policy " + entry.policyId() + " " + entry.version()
                            + " differs from the stored package; ship the change as a new version");
                }
            }
            int changes = 0;
            int live = 0;
            for (List<CatalogEntry> versions : byPolicy(entries).values()) {
                CatalogEntry current = live(versions, drafts);
                if (current != null) live++;
                List<Transition> transitions = new ArrayList<>();
                for (CatalogEntry entry : versions) {
                    Stored before = stored.getOrDefault(entry.key(), new Stored(entry.digest(), "DRAFT", entry.status()));
                    String lifecycle = lifecycle(entry, current, drafts);
                    if (!lifecycle.equals(before.lifecycle()) || !entry.status().equals(before.catalogStatus())) {
                        transitions.add(new Transition(entry, lifecycle));
                    }
                }
                // One live version per policy is a unique index: the old one steps down before the new one goes live.
                transitions.sort(Comparator.comparing(transition -> "PUBLISHED".equals(transition.lifecycle())));
                for (Transition transition : transitions) changes += jdbc.update("""
                        update platform.ai_grid_policy_versions set lifecycle=:lifecycle,catalog_status=:status,
                               published_at=case when :lifecycle='PUBLISHED' then coalesce(published_at,now()) else published_at end
                         where policy_id=:id and version=:version
                        """, new MapSqlParameterSource().addValue("id", transition.entry().policyId())
                        .addValue("version", transition.entry().version()).addValue("status", transition.entry().status())
                        .addValue("lifecycle", transition.lifecycle()));
            }
            return new Result(inserted, changes, live);
        }));
    }

    private static Map<String, List<CatalogEntry>> byPolicy(List<CatalogEntry> entries) {
        Map<String, List<CatalogEntry>> result = new LinkedHashMap<>();
        for (CatalogEntry entry : entries) result.computeIfAbsent(entry.policyId(), id -> new ArrayList<>()).add(entry);
        result.values().forEach(versions -> versions.sort(CatalogEntry.NEWEST_FIRST));
        return result;
    }

    /** The newest version that may run here, or null. Retiring the newest version retires the policy. */
    static CatalogEntry live(List<CatalogEntry> newestFirst, boolean drafts) {
        if ("RETIRED".equals(newestFirst.get(0).status())) return null;
        return newestFirst.stream()
                .filter(entry -> "RELEASED".equals(entry.status()) || drafts && "DRAFT".equals(entry.status()))
                .findFirst().orElse(null);
    }

    private static String lifecycle(CatalogEntry entry, CatalogEntry live, boolean drafts) {
        if ("RETIRED".equals(entry.status())) return "RETIRED";
        if (entry.equals(live)) return "PUBLISHED";
        boolean older = live != null && CatalogEntry.NEWEST_FIRST.compare(entry, live) > 0;
        return older && (drafts || "RELEASED".equals(entry.status())) ? "SUPERSEDED" : "DRAFT";
    }

    private void insert(CatalogEntry entry) {
        JsonNode policy = entry.content();
        boolean correlation = "CORRELATION_PATH".equals(policy.path("evaluationMode").asText());
        JsonNode predicate = correlation ? mapper.createObjectNode()
                : policy.path("evaluationDefinition").path("artifactFacts").path("predicate");
        if (!correlation) predicates.validate(predicate);
        for (JsonNode fact : policy.path("requiredFacts")) requireKnown("fact", "ai_grid_fact_definitions", "fact_key",
                fact.path("factKey").asText(), entry);
        jdbc.update("""
                insert into platform.ai_grid_control_objectives
                    (control_objective_id,name,security_intent,remediation_intent,owner,lifecycle)
                values (:id,:name,:security,:remediation,:owner,'ACTIVE') on conflict (control_objective_id) do nothing
                """, new MapSqlParameterSource().addValue("id", policy.path("controlObjectiveId").asText())
                .addValue("name", policy.path("name").asText()).addValue("security", policy.path("securityIntent").asText())
                .addValue("remediation", policy.path("remediationIntent").asText())
                .addValue("owner", policy.path("owner").asText()));
        jdbc.update("""
                insert into platform.ai_grid_policy_versions
                    (policy_id,version,name,description,severity,lifecycle,catalog_status,workflow_class,artifact_types_json,
                     native_kinds_json,required_capabilities_json,required_relationships_json,relationship_types_json,
                     required_resource_families_json,required_facts_json,predicate_json,reason_code,remediation,
                     framework_mappings_json,parameter_definitions_json,package_digest,package_source_ref,authored_by,
                     control_objective_id,provider,evaluation_mode,evaluation_definition_json,base_evidence_tiers_json,
                     conditional_capabilities_json,certification_parameter_profile_json,release_family,release_wave,
                     governance_owner,evaluation_subject,release_notes)
                values (:id,:version,:name,:description,:severity,'DRAFT',:status,:workflow,cast(:artifactTypes as jsonb),
                     cast(:nativeKinds as jsonb),cast(:capabilities as jsonb),cast(:relationships as jsonb),cast(:relationships as jsonb),
                     '[]'::jsonb,cast(:facts as jsonb),cast(:predicate as jsonb),:reasonCode,:remediation,
                     cast(:mappings as jsonb),cast(:parameters as jsonb),:digest,:source,:owner,
                     :objective,:provider,:mode,cast(:definition as jsonb),cast(:tiers as jsonb),
                     cast(:conditional as jsonb),cast(:profile as jsonb),:family,:wave,:owner,'ARTIFACT',:notes)
                """, new MapSqlParameterSource().addValue("id", entry.policyId()).addValue("version", entry.version())
                .addValue("name", policy.path("name").asText()).addValue("description", policy.path("description").asText())
                .addValue("severity", entry.severity()).addValue("status", entry.status())
                .addValue("notes", entry.releaseNotes())
                .addValue("workflow", policy.path("workflowClass").asText())
                .addValue("artifactTypes", list(policy, "artifactTypes")).addValue("nativeKinds", list(policy, "nativeKinds"))
                .addValue("capabilities", list(policy, "requiredCapabilities"))
                .addValue("relationships", list(policy, "requiredRelationships"))
                .addValue("facts", list(policy, "requiredFacts")).addValue("predicate", predicate.toString())
                .addValue("reasonCode", entry.reasonCode()).addValue("remediation", policy.path("remediationIntent").asText())
                .addValue("mappings", list(policy, "frameworkMappings")).addValue("parameters", list(policy, "parameterDefinitions"))
                .addValue("digest", entry.digest()).addValue("source", policy.path("packageSourceRef").asText())
                .addValue("owner", policy.path("owner").asText()).addValue("objective", policy.path("controlObjectiveId").asText())
                .addValue("provider", policy.path("provider").asText()).addValue("mode", policy.path("evaluationMode").asText())
                .addValue("definition", policy.path("evaluationDefinition").toString())
                .addValue("tiers", list(policy, "baseEvidenceTiers"))
                .addValue("conditional", list(policy, "conditionalCapabilities"))
                .addValue("profile", policy.path("certificationParameterProfile").isObject()
                        ? policy.path("certificationParameterProfile").toString() : null)
                .addValue("family", policy.path("releaseFamily").asText()).addValue("wave", policy.path("wave").asText()));
        jdbc.update("""
                insert into platform.ai_grid_policy_distribution (policy_id,updated_by) values (:id,'ai-grid-catalog-sync')
                on conflict (policy_id) do nothing
                """, Map.of("id", entry.policyId()));
    }

    private void requireKnown(String kind, String table, String column, String key, CatalogEntry entry) {
        Integer known = jdbc.queryForObject("select count(*) from platform." + table + " where " + column
                + "=:key and lifecycle='ACTIVE'", Map.of("key", key), Integer.class);
        if (known == null || known == 0) throw new IllegalStateException("AI policy " + entry.policyId() + " "
                + entry.version() + " uses unknown " + kind + " " + key);
    }

    private static String list(JsonNode policy, String field) {
        return policy.path(field).isArray() ? policy.path(field).toString() : "[]";
    }

    public record CatalogEntry(String policyId, String version, String digest, String status, String severity,
                               String reasonCode, String releaseNotes, JsonNode content) {
        static final Comparator<CatalogEntry> NEWEST_FIRST = Comparator.comparing(CatalogEntry::order).reversed();

        String key() { return policyId + "@" + version; }

        private long order() {
            String[] parts = version.split("\\.");
            return Long.parseLong(parts[0]) * 1_000_000_000L + Long.parseLong(parts[1]) * 1_000_000L
                    + Long.parseLong(parts[2]);
        }
    }
    private record Stored(String digest, String lifecycle, String catalogStatus) {}
    private record Transition(CatalogEntry entry, String lifecycle) {}
    public record Result(int inserted, int lifecycleChanges, int live) {}
}
