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
    private static final Pattern ATTRIBUTE_TO_FACT = Pattern.compile(
            "(?:copy\\(input,\\s*|\\{)\"([A-Za-z0-9]+)\",\\s*\"([a-z0-9_]+(?:\\.[a-z0-9_]+)+)\"");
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
        String versionsBefore = text("select md5(string_agg(row_to_json(v)::text, '' order by policy_id, version))"
                + " from platform.ai_grid_policy_versions v where release_wave is distinct from 'PROVEN_RULES_1'");

        flyway("latest").migrate();

        Map<String, String> after = unwiredRules();
        assertTrue(after.isEmpty(), () -> "Available AI Grid rules that can never be evaluated: " + after);
        assertEquals(otherRules, availableRules(), "Working rules must stay available");
        assertEquals(versionsBefore, text("select md5(string_agg(row_to_json(v)::text, '' order by policy_id, version))"
                + " from platform.ai_grid_policy_versions v where release_wave is distinct from 'PROVEN_RULES_1'"), "Immutable package versions must not change");
        assertEquals("89", text("select count(*) from platform.ai_grid_policy_distribution"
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
        assertEquals("89", text(count));

        new AiGridDemoPolicyAutoPublishService(new NamedParameterJdbcTemplate(source),
                new TransactionTemplate(new DataSourceTransactionManager(source)), true).autoPublishBundledPolicies();

        assertEquals("89", text(count));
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
                            v.evaluation_definition_json::text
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
