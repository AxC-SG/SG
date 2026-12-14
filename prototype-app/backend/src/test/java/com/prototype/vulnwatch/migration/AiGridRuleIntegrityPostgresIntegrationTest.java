package com.prototype.vulnwatch.migration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.aisecurity.service.AiGridDemoPolicyAutoPublishService;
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
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;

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
        flyway("latest").migrate();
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
    }

    @Test
    void demoPublishingLeavesWithdrawnRulesHidden() throws Exception {
        database = LocalPostgresTestDatabase.provision("ai_grid_rule_integrity_demo");
        flyway("latest").migrate();
        DriverManagerDataSource source = new DriverManagerDataSource(
                database.url(), database.username(), database.password());
        String count = "select count(*) from platform.ai_grid_policy_distribution"
                + " where not available and updated_by='platform-v35-no-evidence'";
        assertEquals("86", text(count));

        new AiGridDemoPolicyAutoPublishService(new NamedParameterJdbcTemplate(source),
                new TransactionTemplate(new DataSourceTransactionManager(source)), true).autoPublishBundledPolicies();

        assertEquals("86", text(count));
        assertTrue(unwiredRules().isEmpty());
    }

    private Map<String, String> unwiredRules() throws Exception {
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
                         on v.policy_id=d.policy_id and v.version=d.pinned_version
                      where d.available
                     """)) {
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
        // AGCF-AWS-019 was also mistyped at V37, but its kinds came only from its package, which platform V41 deletes.
        assertEquals(Set.of("AGCF-AWS-005", "AGCF-AWS-006", "AGCF-AWS-008", "AGCF-AWS-009", "AGCF-AWS-013", "AGCF-AWS-021",
                "AGCF-AWS-022", "AGCF-AWS-034", "AGCF-AWS-035", "AGCF-AWS-037"), mistypedAwsRules(true));
        flyway("latest").migrate();
        assertEquals(Set.of(), mistypedAwsRules(true));
        assertEquals(Set.of(), mistypedAwsRules(false), "New versions must name the right type too");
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
                     + (available ? "d.available and d.pinned_version=v.version" : "v.release_wave='PROVEN_RULES_1'"))) {
            while (rows.next()) {
                JsonNode types = json(rows.getString(4));
                JsonNode kinds = json(rows.getString(3));
                if (kinds.isEmpty()) {
                    // Older rules were installed without kinds; their package still names them, unless platform
                    // V41 has since deleted the rule.
                    Path packageFile = Path.of("../policy-packages/agcf/" + rows.getString(1) + "/" + rows.getString(2) + ".json");
                    if (!Files.exists(packageFile)) continue;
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

    private Set<String> availableRules() throws Exception {
        Set<String> result = new TreeSet<>();
        try (Connection connection = connect(); Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "select policy_id from platform.ai_grid_policy_distribution where available")) {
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
