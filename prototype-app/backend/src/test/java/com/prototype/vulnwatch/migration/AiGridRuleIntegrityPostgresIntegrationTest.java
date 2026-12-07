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

        flyway("latest").migrate();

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
    }

    @Test
    void demoPublishingLeavesWithdrawnRulesHidden() throws Exception {
        database = LocalPostgresTestDatabase.provision("ai_grid_rule_integrity_demo");
        flyway("latest").migrate();
        DriverManagerDataSource source = new DriverManagerDataSource(
                database.url(), database.username(), database.password());
        String count = "select count(*) from platform.ai_grid_policy_distribution"
                + " where not available and updated_by='platform-v35-no-evidence'";
        assertEquals("88", text(count));

        new AiGridDemoPolicyAutoPublishService(new NamedParameterJdbcTemplate(source),
                new TransactionTemplate(new DataSourceTransactionManager(source)), true).autoPublishBundledPolicies();

        assertEquals("88", text(count));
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
        assertEquals(Set.of("AGCF-AWS-005", "AGCF-AWS-006", "AGCF-AWS-008", "AGCF-AWS-009", "AGCF-AWS-013", "AGCF-AWS-021",
                "AGCF-AWS-019", "AGCF-AWS-022", "AGCF-AWS-034", "AGCF-AWS-035", "AGCF-AWS-037"), mistypedAwsRules(true));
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
                     + " join platform.ai_grid_policy_distribution d on d.policy_id=v.policy_id where v.provider='AWS' and "
                     + (available ? "d.available and d.pinned_version=v.version" : "v.release_wave='PROVEN_RULES_1'"))) {
            while (rows.next()) {
                JsonNode types = json(rows.getString(4));
                JsonNode kinds = json(rows.getString(3));
                if (kinds.isEmpty()) {
                    // Older rules were installed without kinds; their package still names them.
                    kinds = json(Files.readString(Path.of("../policy-packages/agcf/" + rows.getString(1) + "/"
                            + rows.getString(2) + ".json"))).path("nativeKinds");
                }
                if (types.isEmpty() || kinds.isEmpty()) continue;
                boolean matches = false;
                boolean known = true;
                for (JsonNode kind : kinds) {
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
