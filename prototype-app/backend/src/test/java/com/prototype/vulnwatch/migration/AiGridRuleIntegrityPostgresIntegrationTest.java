package com.prototype.vulnwatch.migration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Every AI Grid rule offered to tenants needs a resource type that a collector creates, a fact that some
 * code produces from a collected value, and, for attack paths, a correlation handler. The check reads
 * collector and producer source for those names, so it proves a rule is wired, not that it is accurate.
 */
@EnabledIfSystemProperty(named = "run.postgres.it", matches = "true")
class AiGridRuleIntegrityPostgresIntegrationTest {

    private static final Path MODULE = Path.of("src/main/java/com/prototype/vulnwatch/aisecurity");
    private static final String ATTACK_PATHS = "select md5(string_agg(to_jsonb(v)::text || to_jsonb(d)::text, '' order by v.policy_id))"
            + " from platform.ai_grid_policy_versions v join platform.ai_grid_policy_distribution d using (policy_id) where policy_id like 'AGCF-XSP-%'";
    private static final String SEVERITIES = "select md5(string_agg(concat(v.policy_id, v.version, v.severity, v.default_selection, d.default_selection), ''"
            + " order by v.policy_id, v.version)) from platform.ai_grid_policy_versions v left join platform.ai_grid_policy_distribution d using (policy_id)";
    private static final Pattern ATTRIBUTE_TO_FACT = Pattern.compile(
            "(?:copy(?:Word|Status)?\\(input,\\s*|\\{)\"([A-Za-z0-9]+)\",\\s*\"([a-z0-9_]+(?:\\.[a-z0-9_]+)+)\"");
    private LocalPostgresTestDatabase.DatabaseConfig database;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void everyAvailableRuleHasCollectedEvidenceAndAHandler() throws Exception {
        database = LocalPostgresTestDatabase.provision("ai_grid_rule_integrity");
        flyway("34").migrate();
        Map<String, String> before = unwiredRules();
        assertEquals(89, before.size(), () -> "Unwired rules on the V34 catalog: " + before);
        assertTrue(before.keySet().containsAll(Set.of("AGCF-AWS-023", "AGCF-AWS-024", "AGCF-AWS-065",
                "AGCF-AZR-027", "AGCF-AZR-048", "AGCF-XSP-007", "AGCF-XSP-012")));
        Set<String> otherRules = new TreeSet<>(availableRules());
        otherRules.removeAll(before.keySet());
        // Platform V39 rewrites only framework mappings and the digest.
        String versionsBefore = text("select md5(string_agg((to_jsonb(v) - 'framework_mappings_json' - 'package_digest')::text, '' order by policy_id, version))"
                + " from platform.ai_grid_policy_versions v where release_wave is distinct from 'PROVEN_RULES_1'");

        flyway("39").migrate();
        String attackPaths = text(ATTACK_PATHS);
        String severities = text(SEVERITIES);
        assertEquals(versionsBefore, text("select md5(string_agg((to_jsonb(v) - 'framework_mappings_json' - 'package_digest')::text, '' order by policy_id, version))"
                + " from platform.ai_grid_policy_versions v where release_wave is distinct from 'PROVEN_RULES_1'"), "Immutable package versions must not change");

        flyway("40").migrate();

        assertEquals(attackPaths, text(ATTACK_PATHS), "Attack-path rules must not change");
        assertEquals(severities, text(SEVERITIES), "Severities and default selections must not change");
        Map<String, String> after = unwiredRules();
        assertTrue(after.isEmpty(), () -> "Available AI Grid rules that can never be evaluated: " + after);
        // Platform V38 also hides ten AWS and fourteen Azure rules; nothing else may change.
        otherRules.removeAll(Set.of("AGCF-AWS-005", "AGCF-AWS-006", "AGCF-AWS-008", "AGCF-AWS-009", "AGCF-AWS-013",
                "AGCF-AWS-021", "AGCF-AWS-022", "AGCF-AWS-034", "AGCF-AWS-035", "AGCF-AWS-037"));
        for (String number : "001 002 009 012 017 018 021 022 023 024 026 030 031 032".split(" ")) {
            assertTrue(otherRules.remove("AGCF-AZR-" + number), number);
        }
        // Platform V40 hides six duplicates and one rule with no collected resource, and shows a corrected one.
        for (String hidden : ("AWS_BEDROCK_GUARDRAIL_NOT_ATTACHED AZURE_AI_LOCAL_AUTH_ENABLED AZURE_RAI_POLICY_NON_BLOCKING_FILTER"
                + " AWS_BEDROCK_PUBLIC_KB_S3 AWS_BEDROCK_WEAK_GUARDRAIL AZURE_AI_DIAGNOSTIC_LOGGING_DISABLED AGCF-AZR-025").split(" ")) {
            assertTrue(otherRules.remove(hidden), hidden);
        }
        otherRules.add("AGCF-AWS-024");
        assertEquals(otherRules, availableRules(), "Working rules must stay available");
        assertEquals("88", text("select count(*) from platform.ai_grid_policy_distribution"
                + " where not available and rollout_stage='PAUSED' and pinned_version is null"
                + " and updated_by='platform-v35-no-evidence'"));

        // Platform V41 deletes the six V40 duplicates and the two V35 legacy rules with no evidence, replaces 37
        // provider-specific rules and the six last legacy rules with 24 provider-neutral AGCF packages, and deletes one
        // rule no collector can match.
        Set<String> hidden = Set.of("AWS_BEDROCK_GUARDRAIL_NOT_ATTACHED", "AWS_BEDROCK_PUBLIC_KB_S3",
                "AWS_BEDROCK_WEAK_GUARDRAIL", "AZURE_AI_DIAGNOSTIC_LOGGING_DISABLED", "AZURE_AI_LOCAL_AUTH_ENABLED",
                "AZURE_RAI_POLICY_NON_BLOCKING_FILTER", "AZURE_SEARCH_DATA_SOURCE_NON_IDENTITY_AUTH",
                "SENSITIVE_AI_DATA_SOURCE_WITH_PUBLIC_CONTENT_ACCESS");
        Set<String> replaced = new TreeSet<>(List.of(
                "AGCF-AWS-001", "AGCF-AWS-002", "AGCF-AWS-003", "AGCF-AWS-007", "AGCF-AWS-010", "AGCF-AWS-011",
                "AGCF-AWS-012", "AGCF-AWS-018", "AGCF-AWS-019", "AGCF-AWS-025", "AGCF-AWS-026", "AGCF-AWS-027",
                "AGCF-AWS-028", "AGCF-AWS-029", "AGCF-AWS-030", "AGCF-AWS-031", "AGCF-AWS-032", "AGCF-AWS-033",
                "AGCF-AWS-036", "AGCF-AWS-038", "AGCF-AZR-003", "AGCF-AZR-004", "AGCF-AZR-005", "AGCF-AZR-006",
                "AGCF-AZR-007", "AGCF-AZR-008", "AGCF-AZR-010", "AGCF-AZR-011", "AGCF-AZR-015", "AGCF-AZR-016",
                "AGCF-AZR-019", "AWS_BEDROCK_INVOCATION_LOGGING_DISABLED", "AWS_BEDROCK_UNAUTH_LAMBDA_URL",
                "AZURE_AI_CUSTOMER_MANAGED_KEY_MISSING", "AZURE_ML_ENDPOINT_LOCAL_AUTH_ENABLED",
                "AZURE_SEARCH_LOCAL_ADMIN_AUTH_ENABLED", "MCP_TARGET_UNHEALTHY_OR_SYNC_UNSUCCESSFUL",
                // The six last legacy rules (no evaluation mode, provider or package) become AGCF packages.
                "AWS_BEDROCK_AGENT_INACTIVE_OR_ROLE_MISSING", "AWS_BEDROCK_WILDCARD_AGENT_ROLE", "AZURE_AI_PRIVATE_ENDPOINT_MISSING",
                "AZURE_AI_UNRESTRICTED_PUBLIC_ACCESS", "AZURE_BOT_PASSWORD_AUTH_WITHOUT_MANAGED_IDENTITY",
                "AZURE_FOUNDRY_AGENT_CODE_INTERPRETER_ENABLED"));
        // No collector reports a PUBLIC_NETWORK_REACHABLE endpoint, so this rule could never match.
        replaced.add("MCP_PUBLIC_ENDPOINT_WITHOUT_CONFIGURED_AUTH");
        Set<String> merged = new TreeSet<>(List.of(
                "AGCF-AGT-001", "AGCF-AGT-002", "AGCF-AGT-003", "AGCF-AGT-004", "AGCF-AGT-005", "AGCF-AGT-006",
                "AGCF-AGT-007", "AGCF-AGT-008", "AGCF-SVC-006", "AGCF-SVC-007", "AGCF-DAT-001", "AGCF-GRD-001",
                "AGCF-GRD-002", "AGCF-GRD-003", "AGCF-GRD-004", "AGCF-MCP-001", "AGCF-MDL-001", "AGCF-MDL-002",
                "AGCF-MDL-003", "AGCF-SVC-001", "AGCF-SVC-002", "AGCF-SVC-003", "AGCF-SVC-004", "AGCF-SVC-005"));
        assertEquals(43 + 1, replaced.size());
        assertEquals(24, merged.size());
        assertTrue(availableRules().containsAll(replaced), "Only available rules are replaced");
        String deletedIds = Stream.concat(hidden.stream(), replaced.stream()).map(id -> "'" + id + "'")
                .collect(Collectors.joining(","));
        String catalogCount = "select count(*) from platform.ai_grid_policy_distribution";
        assertEquals("180", text(catalogCount));
        flyway("41").migrate();
        assertEquals("152", text(catalogCount));
        for (String table : List.of("distribution", "versions", "release_decisions")) {
            assertEquals("0", text("select count(*) from platform.ai_grid_policy_" + table
                    + " where policy_id in (" + deletedIds + ")"), table);
        }
        otherRules.removeAll(replaced);
        otherRules.addAll(merged);
        assertEquals(otherRules, availableRules(), "Only the replaced rules leave and the provider-neutral rules arrive");
        Map<String, String> unwiredMerged = unwiredRules();
        assertTrue(unwiredMerged.isEmpty(), () -> "Merged rules that can never be evaluated: " + unwiredMerged);
        assertEquals("MULTI_CLOUD", text("select provider from platform.ai_grid_policy_versions where policy_id='AGCF-DAT-001'"));
        assertEquals("0", text("select count(*) from platform.ai_grid_policy_versions where release_family is null"),
                "Every rule is an AGCF package");
        assertEquals("0", text("select count(*) from platform.ai_grid_control_objectives o where control_objective_id like 'AGCF-OBJ-%'"
                + " and not exists (select 1 from platform.ai_grid_policy_versions v where v.control_objective_id=o.control_objective_id)"));
        assertEquals("86", text("select count(*) from platform.ai_grid_policy_distribution"
                + " where updated_by='platform-v35-no-evidence'"));

        // An operator pauses a live rule that V42 renames and one it keeps, and changes a paused rule's default.
        text("update platform.ai_grid_policy_distribution set available=false, rollout_stage='PAUSED', canary_tenant_ids_json='[]'"
                + " where policy_id in ('AGCF-AWS-004','AGCF-AGT-003') returning policy_id");
        text("update platform.ai_grid_policy_distribution set default_selection='ENABLED' where policy_id='AGCF-AWS-021' returning policy_id");

        // Platform V42 deletes the paused duplicates and the rules no collector can feed, folds others into
        // provider-neutral rules, and gives every remaining provider-specific rule a generic name and ID. Live logic
        // does not change; the upgrade keeps what the operator did.
        flyway("42").migrate();
        assertEquals("62", text(catalogCount));
        Map<String, String> renamed = Map.ofEntries(Map.entry("AGCF-AWS-004", "AGCF-AGT-009"),
                Map.entry("AGCF-AWS-014", "AGCF-GRD-005"), Map.entry("AGCF-AWS-015", "AGCF-GRD-006"),
                Map.entry("AGCF-AWS-016", "AGCF-GRD-007"), Map.entry("AGCF-AWS-017", "AGCF-DAT-002"),
                Map.entry("AGCF-AWS-020", "AGCF-DAT-003"), Map.entry("AGCF-AWS-024", "AGCF-DAT-004"),
                Map.entry("AGCF-AZR-013", "AGCF-GRD-008"), Map.entry("AGCF-AZR-014", "AGCF-GRD-009"),
                Map.entry("AGCF-AZR-020", "AGCF-MCP-002"), Map.entry("AGCF-AZR-029", "AGCF-AGT-010"));
        otherRules.removeAll(renamed.keySet());
        otherRules.addAll(renamed.values());
        otherRules.removeAll(Set.of("AGCF-AGT-009", "AGCF-AGT-003"));
        assertEquals(otherRules, availableRules(), "Only the renamed rules change their IDs, and paused rules stay paused");
        assertEquals("f|PAUSED|1.0.0", text("select concat_ws('|', available, rollout_stage, pinned_version)"
                + " from platform.ai_grid_policy_distribution where policy_id='AGCF-AGT-009'"), "A renamed rule keeps its pause");
        assertEquals("ENABLED", text("select default_selection from platform.ai_grid_policy_distribution where policy_id='AGCF-DAT-007'"));
        assertEquals("0", text("select count(*) from platform.ai_grid_policy_distribution"
                + " where policy_id like 'AGCF-AWS-%' or policy_id like 'AGCF-AZR-%'"), "Every rule has a generic ID");
        assertEquals("21", text("select count(*) from platform.ai_grid_policy_distribution d join platform.ai_grid_policy_versions v"
                + " using (policy_id) where not d.available and d.rollout_stage='PAUSED' and d.pinned_version is null"
                + " and v.lifecycle='VALIDATED' and d.release_decision_id is null"), "Paused rules can be previewed, not run");
        // Folded and corrected logic of live rules is a 2.0.0 preview: never pinned, never approved.
        assertEquals("10|0|0", text("select concat_ws('|', count(*),"
                + " count(*) filter (where exists (select 1 from platform.ai_grid_policy_release_decisions r"
                + "   where r.policy_id=v.policy_id and r.policy_version=v.version)),"
                + " count(*) filter (where exists (select 1 from platform.ai_grid_policy_distribution d"
                + "   where d.policy_id=v.policy_id and d.pinned_version=v.version)))"
                + " from platform.ai_grid_policy_versions v where v.version='2.0.0' and v.lifecycle='VALIDATED'"));
        Map<String, String> unwiredAll = unwiredRules(false);
        assertTrue(unwiredAll.isEmpty(), () -> "Rule versions, paused, previewed or live, that can never be evaluated: " + unwiredAll);
        assertEquals("0", text("select count(*) from platform.ai_grid_control_objectives o where control_objective_id like 'AGCF-OBJ-%'"
                + " and not exists (select 1 from platform.ai_grid_policy_versions v where v.control_objective_id=o.control_objective_id)"));
        assertEquals("NO", text("select is_nullable from information_schema.columns where table_schema='platform'"
                + " and table_name='ai_grid_policy_versions' and column_name='provider'"), "Every rule names its provider");

        // Platform V43 adds seven paused hardening rules; nothing that was there changes.
        String distributionBefore = text("select md5(string_agg(to_jsonb(d)::text, '' order by policy_id)) from platform.ai_grid_policy_distribution d");
        Set<String> availableBefore = availableRules();
        flyway("43").migrate();
        Set<String> added = Set.of("AGCF-DAT-013", "AGCF-DAT-014", "AGCF-DAT-015", "AGCF-MDL-005", "AGCF-SVC-013",
                "AGCF-SVC-014", "AGCF-SVC-015");
        String addedIds = added.stream().map(id -> "'" + id + "'").collect(Collectors.joining(","));
        assertEquals(distributionBefore, text("select md5(string_agg(to_jsonb(d)::text, '' order by policy_id)) from platform.ai_grid_policy_distribution d"
                + " where policy_id not in (" + addedIds + ")"), "Existing distribution must not change");
        assertEquals(availableBefore, availableRules(), "The new rules are not available");
        assertEquals("7", text("select count(*) from platform.ai_grid_policy_distribution d join platform.ai_grid_policy_versions v"
                + " using (policy_id) where policy_id in (" + addedIds + ") and not d.available and d.rollout_stage='PAUSED'"
                + " and d.pinned_version is null and d.release_decision_id is null and v.lifecycle='VALIDATED' and v.version='1.0.0'"
                + " and v.governance_owner='AI Grid Security Research'"));
        assertEquals("0", text("select count(*) from platform.ai_grid_policy_release_decisions where policy_id in (" + addedIds + ")"),
                "No migration-authored approval");
        assertEquals("0", text("select count(*) from platform.ai_grid_policy_versions where policy_id in (" + addedIds + ")"
                + " and (native_kinds_json::text like '%LINKED_RESOURCE%' or description like 'Prevent the risk condition%')"));
        Map<String, String> unwiredNew = unwiredRules(false);
        assertTrue(unwiredNew.isEmpty(), () -> "Rule versions that can never be evaluated after V43: " + unwiredNew);
        assertEquals("0", text("select count(*) from platform.ai_grid_control_objectives o where control_objective_id like 'AGCF-OBJ-%'"
                + " and not exists (select 1 from platform.ai_grid_policy_versions v where v.control_objective_id=o.control_objective_id)"));

        // Platform V44 gives 20 paused rules real control text and their new package digests. Live rules, their
        // previews and every distribution setting stay as they were; no approval is written.
        Set<String> retexted = Set.of("AGCF-AGT-011", "AGCF-AGT-012", "AGCF-AGT-013", "AGCF-AGT-014", "AGCF-AGT-015",
                "AGCF-AGT-016", "AGCF-DAT-005", "AGCF-DAT-006", "AGCF-DAT-007", "AGCF-DAT-008", "AGCF-DAT-009",
                "AGCF-DAT-010", "AGCF-DAT-011", "AGCF-DAT-012", "AGCF-GRD-010", "AGCF-MDL-004", "AGCF-SVC-008",
                "AGCF-SVC-009", "AGCF-SVC-010", "AGCF-SVC-011");
        String retextedIds = retexted.stream().map(id -> "'" + id + "'").collect(Collectors.joining(","));
        String versionsKey = "select md5(string_agg(to_jsonb(v)::text, '' order by policy_id, version)) from platform.ai_grid_policy_versions v"
                + " where policy_id not in (" + retextedIds + ")";
        String untouchedVersions = text(versionsKey);
        String settingsKey = "select md5(string_agg(concat_ws('|', policy_id, available, default_selection, rollout_stage,"
                + " canary_tenant_ids_json, pinned_version, approved_package_digest, release_decision_id), ',' order by policy_id))"
                + " from platform.ai_grid_policy_distribution";
        String settingsBefore = text(settingsKey);
        String decisionsBefore = text("select count(*) from platform.ai_grid_policy_release_decisions");
        String digestsBefore = text("select string_agg(package_digest, ',' order by policy_id) from platform.ai_grid_policy_versions"
                + " where policy_id in (" + retextedIds + ")");
        flyway("44").migrate();
        assertEquals(untouchedVersions, text(versionsKey), "Only the 20 paused rules change");
        assertEquals(settingsBefore, text(settingsKey), "No distribution setting changes");
        assertEquals(decisionsBefore, text("select count(*) from platform.ai_grid_policy_release_decisions"), "No approval is written");
        assertEquals(availableBefore, availableRules());
        assertNotEquals(digestsBefore, text("select string_agg(package_digest, ',' order by policy_id) from platform.ai_grid_policy_versions"
                + " where policy_id in (" + retextedIds + ")"));
        assertEquals("0", text("select count(*) from platform.ai_grid_policy_versions v join platform.ai_grid_control_objectives o"
                + " using (control_objective_id) where v.policy_id in (" + retextedIds + ")"
                + " and (o.security_intent like 'Prevent the risk condition%' or v.lifecycle <> 'VALIDATED')"));

        // Platform V53 adds a preview version of seven rules for AgentCore. No existing version, setting or approval changes.
        String agentCore = "(('AGCF-AGT-001','2.0.0'),('AGCF-AGT-002','2.0.0'),('AGCF-AGT-003','2.1.0'),('AGCF-AGT-004','2.1.0'),"
                + "('AGCF-AGT-007','2.0.0'),('AGCF-MCP-002','2.1.0'),('AGCF-SVC-001','2.1.0'))";
        String existingKey = "select md5(string_agg(to_jsonb(v)::text, '' order by policy_id, version)) from platform.ai_grid_policy_versions v"
                + " where (policy_id, version) not in " + agentCore;
        String existingVersions = text(existingKey);
        flyway("56").migrate();
        assertEquals(existingVersions, text(existingKey), "Existing versions never change");
        assertEquals(settingsBefore, text(settingsKey), "No distribution setting changes");
        assertEquals(decisionsBefore, text("select count(*) from platform.ai_grid_policy_release_decisions"), "No approval is written");
        assertEquals("7", text("select count(*) from platform.ai_grid_policy_versions where (policy_id, version) in " + agentCore
                + " and lifecycle='VALIDATED' and governance_status='DRAFT' and published_at is null"));
        try (Connection connection = connect(); Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select policy_id, version, package_digest, native_kinds_json::text, framework_mappings_json::text"
                     + " from platform.ai_grid_policy_versions where (policy_id, version) in " + agentCore)) {
            while (rows.next()) {
                byte[] file = Files.readAllBytes(Path.of("../policy-packages/agcf/" + rows.getString(1) + "/" + rows.getString(2) + ".json"));
                assertEquals(java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(file)),
                        rows.getString(3), rows.getString(1) + " package digest");
                assertEquals(mapper.readTree(file).path("nativeKinds"), json(rows.getString(4)), rows.getString(1));
                assertEquals(mapper.readTree(file).path("frameworkMappings"), json(rows.getString(5)), rows.getString(1));
            }
        }
        Map<String, String> unwiredAgentCore = unwiredRules(false);
        assertTrue(unwiredAgentCore.isEmpty(), () -> "Rule versions that can never be evaluated after V53: " + unwiredAgentCore);

        // Platform V57 replaces approval, preview and rollout with one live version per policy. The rules that ran for
        // tenants keep running at the same version; the ones that raised nothing start paused.
        Set<String> ran = policies("select policy_id||'@'||pinned_version from platform.ai_grid_policy_distribution"
                + " where available and default_selection not in ('DISABLED','PREVIEW') and rollout_stage not in ('PAUSED','RETIRED')");
        String contentKey = "select md5(string_agg(concat_ws('|', policy_id, version, package_digest, severity, evaluation_definition_json::text,"
                + " required_facts_json::text, framework_mappings_json::text), ',' order by policy_id, version)) from platform.ai_grid_policy_versions";
        String content = text(contentKey);
        flyway("latest").migrate();
        assertEquals(content, text(contentKey), "No version changes");
        assertEquals(ran, policies("select policy_id||'@'||version from platform.ai_grid_policy_versions v"
                + " join platform.ai_grid_policy_distribution d using (policy_id) where not d.paused and v.lifecycle='PUBLISHED'"));
        assertEquals("0", text("select count(*) from platform.ai_grid_policy_versions where catalog_status<>'DRAFT'"),
                "Nothing is released by a migration");
        assertThrows(java.sql.SQLException.class, () -> text("update platform.ai_grid_policy_versions set severity='LOW'"
                + " where policy_id='AGCF-AGT-001' returning policy_id"), "A stored version never changes");
        assertThrows(java.sql.SQLException.class, () -> text("update platform.ai_grid_policy_versions set lifecycle='PUBLISHED'"
                + " where policy_id='AGCF-AGT-001' and version='2.0.0' returning policy_id"), "One live version per policy");
    }

    private Map<String, String> unwiredRules() throws Exception {
        return unwiredRules(true);
    }

    /** Rules whose resource, facts or handler nothing provides: available ones only, or every rule. */
    private Map<String, String> unwiredRules(boolean availableOnly) throws Exception {
        String collectors = source("aws") + source("azure") + source("copilot");
        String services = source("service");
        String producers = sourceOf(path -> path.getFileName().toString().contains("FactProducer"), "service");
        Map<String, Set<String>> attributesByFact = new HashMap<>();
        Matcher mapping = ATTRIBUTE_TO_FACT.matcher(producers);
        while (mapping.find()) {
            attributesByFact.computeIfAbsent(mapping.group(2), ignored -> new HashSet<>()).add(mapping.group(1));
        }
        String mappingsRemoved = ATTRIBUTE_TO_FACT.matcher(producers).replaceAll("");
        Map<String, String> result = new TreeMap<>();
        try (Connection connection = connect(); Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("""
                     select d.policy_id, v.native_kinds_json::text, v.required_facts_json::text,
                            v.evaluation_definition_json::text, v.artifact_types_json::text
                       from platform.ai_grid_policy_distribution d
                       join platform.ai_grid_policy_versions v
                         on v.policy_id=d.policy_id and (v.version=d.pinned_version or not %s)
                      where d.available or not %s
                     """.formatted(availableOnly, availableOnly))) {
            while (rows.next()) {
                Set<String> problems = new TreeSet<>();
                JsonNode kinds = json(rows.getString(2));
                JsonNode correlation = json(rows.getString(4)).path("correlationPath");
                if (correlation.isObject()) {
                    String id = correlation.path("correlationId").asText();
                    if (!services.contains("case \"" + id + "\"")) problems.add("no handler for " + id);
                } else {
                    boolean created = kinds.isEmpty();
                    for (JsonNode kind : kinds) created |= quoted(collectors, kind.asText());
                    if (!created) problems.add("no collector creates " + kinds);
                    for (JsonNode fact : json(rows.getString(3))) {
                        String key = fact.path("factKey").asText();
                        boolean produced = quoted(mappingsRemoved, key)
                                || attributesByFact.getOrDefault(key, Set.of()).stream()
                                .anyMatch(attribute -> quoted(collectors, attribute));
                        if (!produced) problems.add("no collected value for " + key);
                    }
                }
                if (!problems.isEmpty()) result.put(rows.getString(1), String.join("; ", problems));
            }
        }
        return result;
    }

    /** Names a rule whose resource type differs from the one the AWS collector gives the same kind. */
    @Test
    void everyAvailableAwsRuleNamesTheTypeItsCollectorCreates() throws Exception {
        database = LocalPostgresTestDatabase.provision("ai_grid_rule_types");
        flyway("37").migrate();
        // AGCF-AWS-005, 006, 009 and 019 were also mistyped at V37, but their kinds came only from their packages,
        // which platforms V41 and V42 delete.
        assertEquals(Set.of("AGCF-AWS-008", "AGCF-AWS-013", "AGCF-AWS-021",
                "AGCF-AWS-022", "AGCF-AWS-034", "AGCF-AWS-035", "AGCF-AWS-037"), mistypedAwsRules(true));
        flyway("56").migrate();
        assertEquals(Set.of(), mistypedAwsRules(true));
        assertEquals(Set.of(), mistypedAwsRules(false), "Paused rules must name the right type too");
        assertEquals(Set.of(), availableRulesWithoutPackage(), "Every available rule's pinned version has a package file");
    }

    private Set<String> mistypedAwsRules(boolean available) throws Exception {
        Map<String, Set<String>> typesByKind = new HashMap<>();
        Matcher created = Pattern.compile("\"([A-Z_]+)\",\\s*\"(AWS_[A-Z_]+)\"").matcher(source("aws"));
        while (created.find()) typesByKind.computeIfAbsent(created.group(2), ignored -> new HashSet<>()).add(created.group(1));
        Set<String> result = new TreeSet<>();
        try (Connection connection = connect(); Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select v.policy_id, v.version, v.native_kinds_json::text,"
                     + " v.artifact_types_json::text from platform.ai_grid_policy_versions v"
                     + " join platform.ai_grid_policy_distribution d on d.policy_id=v.policy_id where v.provider in ('AWS','MULTI_CLOUD')"
                     + " and v.evaluation_mode is distinct from 'CORRELATION_PATH' and "
                     + (available ? "d.available and d.pinned_version=v.version" : "not d.available"))) {
            while (rows.next()) {
                JsonNode types = json(rows.getString(4));
                JsonNode kinds = json(rows.getString(3));
                if (kinds.isEmpty()) {
                    // Older rules were installed without kinds; their package still names them. Only a rule a later
                    // migration deleted may have no package; a rule still in the catalog must have one.
                    Path packageFile = Path.of("../policy-packages/agcf/" + rows.getString(1) + "/" + rows.getString(2) + ".json");
                    if (!Files.exists(packageFile)) {
                        if (available && catalogRules().contains(rows.getString(1))) {
                            throw new AssertionError("Available rule has no package file: " + packageFile);
                        }
                        continue;
                    }
                    kinds = json(Files.readString(packageFile)).path("nativeKinds");
                }
                if (types.isEmpty() || kinds.isEmpty()) continue;
                boolean matches = false;
                boolean known = true;
                for (JsonNode kind : kinds) {
                    if (!kind.asText().startsWith("AWS_")) continue; // a multi-cloud rule's other kinds
                    if ("AWS_BEDROCK_AGENT".equals(kind.asText()) && kinds.size() > 1) continue;
                    Set<String> made = typesByKind.get(kind.asText());
                    if (made == null) known = false;
                    else for (JsonNode type : types) matches |= made.contains(type.asText());
                }
                if (known && !matches) result.add(rows.getString(1));
            }
        }
        return result;
    }

    /** The rules in the packaged catalog, which keep their package files. */
    private static Set<String> catalogRules() throws IOException {
        Set<String> result = new TreeSet<>();
        new ObjectMapper().readTree(Files.readString(Path.of("../policy-packages/agcf/catalog.json")))
                .path("policies").forEach(policy -> result.add(policy.path("policyId").asText()));
        return result;
    }

    private Set<String> availableRulesWithoutPackage() throws Exception {
        Set<String> result = new TreeSet<>();
        try (Connection connection = connect(); Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("select policy_id, pinned_version from platform.ai_grid_policy_distribution"
                     + " where available")) {
            while (rows.next()) {
                if (!Files.exists(Path.of("../policy-packages/agcf/" + rows.getString(1) + "/" + rows.getString(2) + ".json"))) {
                    result.add(rows.getString(1) + "@" + rows.getString(2));
                }
            }
        }
        return result;
    }

    private Set<String> availableRules() throws Exception {
        return policies("select policy_id from platform.ai_grid_policy_distribution where available");
    }

    private Set<String> policies(String sql) throws Exception {
        Set<String> result = new TreeSet<>();
        try (Connection connection = connect(); Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            while (rows.next()) result.add(rows.getString(1));
        }
        return result;
    }

    private JsonNode json(String value) throws IOException {
        return mapper.readTree(value == null ? "{}" : value);
    }

    private static boolean quoted(String source, String value) {
        return source.contains("\"" + value + "\"");
    }

    private static String source(String directory) throws IOException {
        return sourceOf(path -> path.toString().endsWith(".java"), directory);
    }

    private static String sourceOf(java.util.function.Predicate<Path> filter, String directory) throws IOException {
        try (Stream<Path> files = Files.list(MODULE.resolve(directory))) {
            return files.filter(filter).map(path -> {
                try {
                    return Files.readString(path);
                } catch (IOException ex) {
                    throw new UncheckedIOException(ex);
                }
            }).collect(Collectors.joining("\n"));
        }
    }

    private String text(String sql) throws Exception {
        try (Connection connection = connect(); Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(sql)) {
            rows.next();
            return rows.getString(1);
        }
    }

    private Connection connect() throws Exception {
        return DriverManager.getConnection(database.url(), database.username(), database.password());
    }

    private Flyway flyway(String target) {
        return Flyway.configure().configuration(Map.of("flyway.postgresql.transactional.lock", "false"))
                .dataSource(database.url(), database.username(), database.password())
                .defaultSchema("public")
                .locations("filesystem:src/main/resources/db/migration/postgres_reset")
                .target(target).load();
    }
}
