package com.prototype.vulnwatch.aisecurity.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.service.FindingRiskAttributes;
import com.prototype.vulnwatch.service.FindingRiskAttributes.AiContext;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Builds the Findings Score attributes of a finding: its own parts, its resolved owner team and the AI context of the
 * AI artifacts it is linked to. Links:
 * <ul>
 *   <li>AI policy violation: its PRIMARY subject (an artifact, or a system's accepted current members);</li>
 *   <li>AI exposure: its open validated exposure paths, by {@code finding_id} or its EXPOSURE_PATH subject (root cause
 *   and every associated artifact);</li>
 *   <li>CVE on a declared AI-BOM resource: ACTIVE links to LINKED resources' artifacts.</li>
 * </ul>
 * Other findings get no AI context. A fact counts only when it would satisfy an AI Grid assessment: state KNOWN,
 * not observed after {@code asOf}, inside {@code valid_until}, of its definition's value type and evidence class,
 * and younger than the definition's maximum age. Callers own the transaction and the tenant context.
 */
@Service
public class FindingRiskContext {

    /** Azure Bot channels reachable by people outside the organization (owner decision, December 12, 2026). */
    static final Set<String> PUBLIC_BOT_CHANNELS = Set.of("webchat", "directline", "facebook", "slack", "telegram",
            "sms", "twilio", "email", "line");

    private static final Predicate<JsonNode> IS_TRUE = value -> value != null && value.isBoolean() && value.asBoolean();
    private static final Predicate<JsonNode> PUBLIC_CHANNEL = value -> value != null && value.isTextual()
            && PUBLIC_BOT_CHANNELS.contains(channelKey(value.asText()));

    /** One fact that answers an AI context option: true when {@code test} holds, false otherwise. */
    record FactRule(String option, String factKey, Predicate<JsonNode> test) {}

    /**
     * The fact-to-option table. Adding a fact is one line. {@code mcp.external_or_unapproved_verified} has no
     * producer yet and is kept so it counts as soon as one exists.
     */
    static final List<FactRule> RULES = List.of(
            new FactRule("internetReachable", "network.internet_reachability_verified", IS_TRUE),
            new FactRule("internetReachable", "network.effective_public_network_exposure", IS_TRUE),
            new FactRule("publicAccessConfigured", "network.public_access_configured", IS_TRUE),
            new FactRule("publicAccessConfigured", "data.storage_public_blob_access", IS_TRUE),
            new FactRule("publicAccessConfigured", "data.vector_store_public_network_access", IS_TRUE),
            new FactRule("publicAccessConfigured", "mcp.endpoint_public_without_adequate_auth", IS_TRUE),
            new FactRule("publicAccessConfigured", "mcp.bot_public_without_strong_auth", IS_TRUE),
            new FactRule("secretAccess", "impact.secret_or_consequential_access_confirmed", IS_TRUE),
            new FactRule("secretAccess", "search.data_source_secret_authentication", IS_TRUE),
            new FactRule("sensitiveData", "data.sensitive_access_confirmed", IS_TRUE),
            new FactRule("sensitiveData", "data.sensitivity_confirmed", IS_TRUE),
            new FactRule("externalFacingAgent", "bot.channel_type_configured", PUBLIC_CHANNEL),
            new FactRule("externalFacingAgent", "mcp.external_or_unapproved_verified", IS_TRUE),
            new FactRule("autonomousExecution", "agent.autonomous_execution_verified", IS_TRUE),
            new FactRule("autonomousExecution", "agent.code_interpreter_enabled_configured", IS_TRUE),
            new FactRule("privilegedIdentity", "identity.effective_excessive_privilege_derived", IS_TRUE),
            new FactRule("privilegedIdentity", "identity.high_impact_wildcard_permission", IS_TRUE),
            new FactRule("privilegedIdentity", "identity.can_elevate_access", IS_TRUE),
            new FactRule("privilegedIdentity", "identity.unapproved_privileged_role_access", IS_TRUE));

    static final Set<String> FACT_KEYS = RULES.stream().map(FactRule::factKey)
            .collect(java.util.stream.Collectors.toUnmodifiableSet());

    private static final List<String> SEVERITY_ORDER = List.of("LOW", "MEDIUM", "HIGH", "CRITICAL");

    /** An accepted fact: its value and when it stops counting. */
    record AcceptedFact(String factKey, JsonNode value, Instant countsUntil) {}

    /**
     * The resolved attributes, the AI artifacts they came from, and the earliest time an accepted fact stops counting
     * ({@code null} when no fact was used); a rescore is due then.
     */
    public record Resolved(FindingRiskAttributes attributes, Set<UUID> artifactIds, Instant contextValidUntil) {}

    private final NamedParameterJdbcTemplate jdbc;
    private final ObjectMapper objectMapper;

    public FindingRiskContext(NamedParameterJdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc = jdbc;
        this.objectMapper = objectMapper;
    }

    public Resolved resolve(Finding finding, Instant asOf) {
        return resolve(finding, finding.getVulnerability(), asOf);
    }

    /**
     * Resolves with {@code vulnerability} in place of the finding's own (approved effective intelligence). A finding
     * without a vulnerability (AI policy, AI exposure, crypto) carries its rule severity instead.
     */
    public Resolved resolve(Finding finding, com.prototype.vulnwatch.domain.Vulnerability vulnerability, Instant asOf) {
        String kind = finding.getFindingKind();
        FindingRiskAttributes.Builder builder = FindingRiskAttributes.builder()
                .vulnerability(vulnerability, finding.getSeverityOverride())
                .asset(finding.getAsset())
                .component(finding.getComponent())
                .findingKind(kind);
        if (vulnerability == null) builder.ruleSeverity(finding.getSeverityOverride());
        if (finding.getId() == null) {
            return new Resolved(builder.build(), Set.of(), null);
        }
        builder.resolvedOwnerTeam(ownerTeam(finding.getId()));
        if ("AI_POSTURE".equals(kind)) builder.frameworks(frameworks(finding.getPolicyId(), finding.getPolicyVersion()));

        List<ExposurePath> ownPaths = "AI_EXPOSURE".equals(kind) ? ownPaths(finding.getId()) : List.of();
        Set<UUID> artifacts = switch (kind == null ? "" : kind) {
            case "AI_POSTURE" -> postureArtifacts(finding.getId(), asOf);
            case "AI_EXPOSURE" -> pathArtifacts(ownPaths.stream().map(ExposurePath::id).toList());
            default -> aiBomArtifacts(finding.getId());
        };
        if (artifacts.isEmpty() && ownPaths.isEmpty()) {
            return new Resolved(builder.build(), Set.of(), null);
        }
        List<ExposurePath> paths = "AI_EXPOSURE".equals(kind) ? ownPaths : pathsThrough(artifacts);
        Map<UUID, List<AcceptedFact>> facts = acceptedFacts(artifacts, asOf);
        AiContext context = context(facts.values().stream().flatMap(List::stream).toList(), paths);
        Instant validUntil = facts.values().stream().flatMap(List::stream).map(AcceptedFact::countsUntil)
                .filter(java.util.Objects::nonNull).min(Instant::compareTo).orElse(null);
        return new Resolved(builder.aiContext(context).build(), Set.copyOf(artifacts), validUntil);
    }

    /**
     * Folds accepted facts of every linked artifact into AI context: an option is true when any fact says so, false
     * when facts exist and none does, unknown otherwise. Exposure paths set the path options.
     */
    static AiContext context(Collection<AcceptedFact> facts, List<ExposurePath> paths) {
        Map<String, Boolean> options = new HashMap<>();
        for (AcceptedFact fact : facts) {
            for (FactRule rule : RULES) {
                if (!rule.factKey().equals(fact.factKey())) continue;
                options.merge(rule.option(), rule.test().test(fact.value()), Boolean::logicalOr);
            }
        }
        String pathSeverity = paths.stream().map(ExposurePath::severity)
                .max(java.util.Comparator.comparingInt(FindingRiskContext::severityRank)).orElse(null);
        return new AiContext(options.get("internetReachable"), options.get("publicAccessConfigured"),
                options.get("secretAccess"), options.get("sensitiveData"), options.get("externalFacingAgent"),
                options.get("autonomousExecution"), options.get("privilegedIdentity"),
                paths.isEmpty() ? null : Boolean.TRUE, pathSeverity);
    }

    static String channelKey(String channel) {
        String key = channel.trim().toLowerCase(Locale.ROOT).replace("_", "").replace("-", "");
        return key.endsWith("channel") ? key.substring(0, key.length() - "channel".length()) : key;
    }

    private static int severityRank(String severity) {
        return severity == null ? -1 : SEVERITY_ORDER.indexOf(severity.toUpperCase(Locale.ROOT));
    }

    record ExposurePath(UUID id, String severity) {}

    private String ownerTeam(UUID findingId) {
        List<String> names = jdbc.queryForList("""
                select t.name from findings f
                  join ownership_effective_assignment e on e.subject_id = f.ownership_subject_id
                  join team t on t.id = e.owner_team_id
                 where f.id = :id and e.ownership_status = 'OWNED'
                """, Map.of("id", findingId), String.class);
        return names.isEmpty() ? null : names.get(0);
    }

    private List<String> frameworks(String policyId, String policyVersion) {
        if (policyId == null || policyVersion == null) return List.of();
        return jdbc.queryForList("""
                select distinct m->>'framework' from platform.ai_grid_policy_versions p
                 cross join lateral platform.ai_grid_registered_framework_mappings(p.framework_mappings_json) r(mappings)
                 cross join lateral jsonb_array_elements(
                       case when jsonb_typeof(r.mappings) = 'array' then r.mappings else '[]'::jsonb end) m
                 where p.policy_id = :policyId and p.version = :version and m->>'framework' is not null
                 order by 1
                """, Map.of("policyId", policyId, "version", policyVersion), String.class);
    }

    /** The posture finding's PRIMARY subject: an artifact, or the accepted members of a system's current revision. */
    private Set<UUID> postureArtifacts(UUID findingId, Instant asOf) {
        return new LinkedHashSet<>(jdbc.queryForList("""
                select fs.subject_id from finding_subjects fs
                  join ai_security_artifacts a on a.id = fs.subject_id
                 where fs.finding_id = :id and fs.subject_role = 'PRIMARY' and fs.subject_type = 'ARTIFACT'
                union
                select m.artifact_id from finding_subjects fs
                  join ai_grid_systems s on s.id = fs.subject_id and s.status = 'ACTIVE'
                  join ai_grid_system_revisions r on r.system_id = s.id and r.revision = s.current_revision
                  join ai_grid_system_memberships m on m.system_revision_id = r.id and m.membership_state = 'ACCEPTED'
                 where fs.finding_id = :id and fs.subject_role = 'PRIMARY' and fs.subject_type in ('SYSTEM','AI_SYSTEM')
                   and (m.valid_until is null or m.valid_until > :asOf)
                """, new MapSqlParameterSource().addValue("id", findingId).addValue("asOf", Timestamp.from(asOf)),
                UUID.class));
    }

    private List<ExposurePath> ownPaths(UUID findingId) {
        return jdbc.query("""
                select p.id, p.severity from ai_grid_exposure_paths p
                 where p.state = 'VALIDATED_EXPOSURE' and p.status = 'OPEN' and p.correlation_id not in %s
                   and (p.finding_id = :id or exists (
                        select 1 from finding_subjects fs where fs.finding_id = :id
                           and fs.subject_type = 'EXPOSURE_PATH' and fs.subject_id = p.id))
                 order by p.id
                """.formatted(AiGridPolicyResolution.inactiveCorrelations()), Map.of("id", findingId), (rs, n) -> new ExposurePath(rs.getObject(1, UUID.class), rs.getString(2)));
    }

    private Set<UUID> pathArtifacts(List<UUID> pathIds) {
        if (pathIds.isEmpty()) return Set.of();
        return new LinkedHashSet<>(jdbc.queryForList("""
                select root_cause_artifact_id from ai_grid_exposure_paths where id in (:ids)
                union
                select artifact_id from ai_grid_exposure_associations
                 where exposure_path_id in (:ids) and artifact_id is not null
                """, Map.of("ids", pathIds), UUID.class));
    }

    private List<ExposurePath> pathsThrough(Set<UUID> artifacts) {
        if (artifacts.isEmpty()) return List.of();
        return jdbc.query("""
                select distinct p.id, p.severity from ai_grid_exposure_paths p
                 where p.state = 'VALIDATED_EXPOSURE' and p.status = 'OPEN' and p.correlation_id not in %s
                   and (p.root_cause_artifact_id in (:ids) or exists (
                        select 1 from ai_grid_exposure_associations x
                         where x.exposure_path_id = p.id and x.artifact_id in (:ids)))
                 order by p.id
                """.formatted(AiGridPolicyResolution.inactiveCorrelations()), Map.of("ids", artifacts), (rs, n) -> new ExposurePath(rs.getObject(1, UUID.class), rs.getString(2)));
    }

    /** Artifacts of LINKED AI-BOM resources the CVE finding is ACTIVE-linked to; unverified or ambiguous give none. */
    private Set<UUID> aiBomArtifacts(UUID findingId) {
        return new LinkedHashSet<>(jdbc.queryForList("""
                select distinct r.linked_artifact_id from ai_bom_resource_vulnerability_links l
                  join ai_bom_declared_resources r on r.id = l.declared_resource_id
                 where l.finding_id = :id and l.status = 'ACTIVE' and r.deployment_state = 'LINKED'
                   and r.linked_artifact_id is not null
                """, Map.of("id", findingId), UUID.class));
    }

    /**
     * The current fact per artifact and key (configuration facts from the latest complete snapshot of each scope,
     * host-context facts by observation time; the newest wins), kept only when accepted.
     */
    Map<UUID, List<AcceptedFact>> acceptedFacts(Set<UUID> artifacts, Instant asOf) {
        if (artifacts.isEmpty()) return Map.of();
        Map<String, Definition> definitions = definitions();
        Map<UUID, Map<String, Candidate>> latest = new LinkedHashMap<>();
        MapSqlParameterSource params = new MapSqlParameterSource().addValue("ids", artifacts)
                .addValue("keys", FACT_KEYS).addValue("asOf", Timestamp.from(asOf));
        jdbc.query("""
                select f.artifact_id, f.fact_key, f.value_type, f.value_json::text, f.state, f.evidence_class,
                       f.observed_at, f.valid_until
                  from ai_grid_facts f
                 where f.artifact_id in (:ids) and f.fact_key in (:keys)
                   and f.snapshot_manifest_id in (select id from (%s) heads)
                union all
                select h.artifact_id, h.fact_key, h.value_type, h.value_json::text, h.state, h.evidence_class,
                       h.observed_at, h.valid_until
                  from ai_grid_host_context_facts h
                 where h.artifact_id in (:ids) and h.fact_key in (:keys) and h.valid_from <= :asOf
                """.formatted(AiGridCurrentEvidence.SCOPE_MANIFESTS), params, rs -> {
            Candidate candidate = new Candidate(rs.getString(2), rs.getString(3), tree(rs.getString(4)),
                    rs.getString(5), rs.getString(6), rs.getTimestamp(7).toInstant(),
                    rs.getTimestamp(8) == null ? null : rs.getTimestamp(8).toInstant());
            latest.computeIfAbsent(rs.getObject(1, UUID.class), ignored -> new HashMap<>())
                    .merge(candidate.factKey(), candidate,
                            (a, b) -> b.observedAt().isAfter(a.observedAt()) ? b : a);
        });
        Map<UUID, List<AcceptedFact>> result = new LinkedHashMap<>();
        latest.forEach((artifactId, byKey) -> byKey.values().forEach(candidate -> {
            AcceptedFact accepted = accept(candidate, definitions.get(candidate.factKey()), asOf);
            if (accepted != null) result.computeIfAbsent(artifactId, ignored -> new ArrayList<>()).add(accepted);
        }));
        return result;
    }

    record Candidate(String factKey, String valueType, JsonNode value, String state, String evidenceClass,
                     Instant observedAt, Instant validUntil) {}

    record Definition(String valueType, Set<String> evidenceClasses, long maxAgeSeconds) {}

    /** Mirrors {@code AiGridAssessmentService.issue}: the same fact counts for Risk exactly when it counts there. */
    static AcceptedFact accept(Candidate fact, Definition definition, Instant asOf) {
        if (definition == null || !"KNOWN".equals(fact.state())) return null;
        if (fact.observedAt().isAfter(asOf)) return null;
        if (fact.validUntil() != null && fact.validUntil().isBefore(asOf)) return null;
        if (!definition.valueType().equals(fact.valueType())
                || !definition.evidenceClasses().contains(fact.evidenceClass())) return null;
        Instant ageLimit = fact.observedAt().plusSeconds(definition.maxAgeSeconds());
        if (ageLimit.isBefore(asOf)) return null;
        Instant countsUntil = fact.validUntil() == null || ageLimit.isBefore(fact.validUntil()) ? ageLimit
                : fact.validUntil();
        return new AcceptedFact(fact.factKey(), fact.value(), countsUntil);
    }

    private Map<String, Definition> definitions() {
        Map<String, Definition> result = new HashMap<>();
        jdbc.query("""
                select fact_key, value_type, allowed_evidence_classes_json::text, default_max_age_seconds
                  from platform.ai_grid_fact_definitions
                 where lifecycle = 'ACTIVE' and fact_key in (:keys)
                 order by fact_key, version
                """, Map.of("keys", FACT_KEYS), rs -> {
            Set<String> classes = new LinkedHashSet<>();
            tree(rs.getString(3)).forEach(node -> classes.add(node.asText()));
            result.put(rs.getString(1), new Definition(rs.getString(2), classes, rs.getLong(4)));
        });
        return result;
    }

    private JsonNode tree(String json) {
        try {
            return json == null ? null : objectMapper.readTree(json);
        } catch (Exception e) {
            return null;
        }
    }
}
