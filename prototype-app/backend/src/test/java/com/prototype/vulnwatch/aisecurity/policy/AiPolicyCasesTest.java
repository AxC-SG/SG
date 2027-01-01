package com.prototype.vulnwatch.aisecurity.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * Runs the test cases of every policy version ({@code <version>.cases.json} beside its package) through the real
 * predicate engine. The catalog check requires a FAIL, a PASS and a NO_DECISION case before a version may be released.
 */
class AiPolicyCasesTest {
    private static final Path PACKAGES = Path.of("../policy-packages/agcf");
    private static final ObjectMapper JSON = new ObjectMapper();
    private final AiGridPredicateEngine engine = new AiGridPredicateEngine();

    @TestFactory
    List<DynamicTest> everyCaseGetsTheDecisionItNames() throws IOException {
        List<Path> files;
        try (Stream<Path> paths = Files.walk(PACKAGES, 2)) {
            files = paths.filter(path -> path.toString().endsWith(".cases.json")).sorted().toList();
        }
        assertFalse(files.isEmpty(), "No policy test cases were found");
        return files.stream().flatMap(this::tests).toList();
    }

    /** The settings page saves every list as one text value, so the newest version of each policy must accept that. */
    @Test
    void everyPolicyAcceptsASavedList() {
        List<String> refused = new ArrayList<>();
        newestVersions().forEach((id, policy) -> {
            Map<String, Object> parameters = new HashMap<>();
            policy.path("parameterDefinitions").forEach(definition -> parameters.put(definition.path("key").asText(),
                    "STRING_LIST".equals(definition.path("type").asText()) ? "one, two"
                            : JSON.convertValue(definition.get("defaultValue"), Object.class)));
            JsonNode predicate = policy.path("evaluationDefinition").path("artifactFacts").path("predicate");
            if (predicate.isMissingNode()) return;
            try {
                engine.validateParameters(predicate, parameters);
            } catch (IllegalArgumentException error) {
                refused.add(id + ": " + error.getMessage());
            }
        });
        assertEquals(List.of(), refused, "Use not_in_list or any_not_in for a list setting, not in");
    }

    private static int[] parts(String version) {
        return Arrays.stream(version.split("\\.")).mapToInt(Integer::parseInt).toArray();
    }

    private Stream<DynamicTest> tests(Path file) {
        JsonNode policy = read(Path.of(file.toString().replace(".cases.json", ".json")));
        String label = policy.path("policyId").asText() + " " + policy.path("version").asText();
        return Stream.iterate(0, index -> index + 1).limit(read(file).path("cases").size()).map(index -> {
            JsonNode testCase = read(file).path("cases").get(index);
            return DynamicTest.dynamicTest(label + ": " + testCase.path("name").asText(),
                    () -> assertEquals(testCase.path("expect").asText(), decide(policy, testCase)));
        });
    }

    /** The order of AiGridAssessmentService.evaluateSubject for a rule that reads one resource's own facts. */
    private String decide(JsonNode policy, JsonNode testCase) {
        JsonNode rule = policy.path("evaluationDefinition").path("artifactFacts");
        assertTrue("ARTIFACT_FACTS".equals(policy.path("evaluationMode").asText())
                        && policy.path("requiredRelationships").isEmpty() && rule.path("onlyWhenUsersReach").isMissingNode(),
                "A policy that follows relationships needs a Postgres integration test; fact cases cannot prove it");
        String kind = nativeKind(policy, testCase);
        Map<String, JsonNode> facts = new HashMap<>();
        testCase.path("facts").fields().forEachRemaining(fact -> facts.put(fact.getKey(), fact.getValue()));
        checkFacts(policy, rule, facts);
        Instant asOf = testCase.hasNonNull("asOf") ? Instant.parse(testCase.path("asOf").asText()) : Instant.now();
        Map<String, Object> parameters = new HashMap<>();
        policy.path("parameterDefinitions").forEach(definition -> {
            if (definition.hasNonNull("defaultValue")) {
                parameters.put(definition.path("key").asText(), JSON.convertValue(definition.get("defaultValue"), Object.class));
            }
        });
        testCase.path("parameters").fields().forEachRemaining(parameter ->
                parameters.put(parameter.getKey(), JSON.convertValue(parameter.getValue(), Object.class)));
        for (JsonNode key : rule.path("requiredParameters")) {
            if (AiGridPredicateEngine.values(JSON.valueToTree(parameters.get(key.asText()))).isEmpty()) return "NO_DECISION";
        }
        String onlyWith = onlyWithFact(rule, kind);
        if (!onlyWith.isEmpty() && !facts.containsKey(onlyWith)) return "NOT_APPLICABLE";
        if (!hasAll(facts, policy.path("requiredFacts"))) return "NO_DECISION";
        if (!engine.evaluate(rule.path("predicate"), facts, parameters, asOf)) {
            return rule.path("passRequires").isObject() && !engine.evaluate(rule.path("passRequires"), facts, parameters, asOf)
                    ? "NO_DECISION" : "PASS";
        }
        // Another policy reports the same problem. The real evaluator also checks that the tenant runs that policy.
        for (JsonNode cover : rule.path("coveredBy")) {
            if (hasAll(facts, cover.path("requiredFacts")) && engine.evaluate(cover.path("when"), facts, parameters, asOf)
                    && texts(newest(cover.path("policyId").asText()).path("nativeKinds")).contains(kind)) return "NOT_APPLICABLE";
        }
        return "FAIL";
    }

    /** A policy for one kind of resource needs no kind in its cases; a wrong or missing kind is a mistake in the case. */
    private static String nativeKind(JsonNode policy, JsonNode testCase) {
        List<String> kinds = texts(policy.path("nativeKinds"));
        String kind = testCase.path("nativeKind").asText(kinds.size() == 1 ? kinds.get(0) : "");
        JsonNode rule = policy.path("evaluationDefinition").path("artifactFacts");
        boolean needed = rule.path("onlyWithFact").isObject() || !rule.path("coveredBy").isEmpty();
        assertTrue(kind.isEmpty() ? !needed : kinds.contains(kind), "Name one of the policy's kinds in nativeKind: " + kinds);
        return kind;
    }

    private static String onlyWithFact(JsonNode rule, String kind) {
        JsonNode marker = rule.path("onlyWithFact");
        return marker.isObject() ? marker.path(kind).asText("") : marker.asText("");
    }

    /** A misspelled fact or a value of the wrong type would otherwise prove "not assessed" by accident. */
    private static void checkFacts(JsonNode policy, JsonNode rule, Map<String, JsonNode> facts) {
        Map<String, String> types = new HashMap<>();
        JsonNode marker = rule.path("onlyWithFact");
        if (marker.isObject()) marker.forEach(key -> types.put(key.asText(), "BOOLEAN"));
        else if (marker.isTextual()) types.put(marker.asText(), "BOOLEAN");
        rule.path("coveredBy").forEach(cover -> cover.path("requiredFacts").forEach(fact ->
                types.put(fact.path("factKey").asText(), fact.path("valueType").asText())));
        policy.path("requiredFacts").forEach(fact -> types.put(fact.path("factKey").asText(), fact.path("valueType").asText()));
        facts.forEach((key, value) -> {
            assertTrue(types.containsKey(key), key + " is not a fact this policy reads: " + types.keySet());
            boolean matches = switch (types.get(key)) {
                case "BOOLEAN" -> value.isBoolean();
                case "NUMBER" -> value.isNumber();
                case "STRING", "TIMESTAMP" -> value.isTextual();
                default -> true;
            };
            assertTrue(matches, key + " must be a " + types.get(key));
        });
    }

    private static boolean hasAll(Map<String, JsonNode> facts, JsonNode requirements) {
        for (JsonNode requirement : requirements) if (!facts.containsKey(requirement.path("factKey").asText())) return false;
        return true;
    }

    private static List<String> texts(JsonNode list) {
        List<String> result = new ArrayList<>();
        list.forEach(value -> result.add(value.asText()));
        return result;
    }

    private static JsonNode newest(String policyId) {
        return newestVersions().get(policyId);
    }

    private static Map<String, JsonNode> newestVersions() {
        Map<String, JsonNode> newest = new TreeMap<>();
        for (JsonNode entry : read(PACKAGES.resolve("catalog.json")).path("policies")) {
            String id = entry.path("policyId").asText();
            String version = entry.path("version").asText();
            if (!newest.containsKey(id) || Arrays.compare(parts(version), parts(newest.get(id).path("version").asText())) > 0) {
                newest.put(id, read(PACKAGES.resolve(id).resolve(version + ".json")));
            }
        }
        return newest;
    }

    private static JsonNode read(Path file) {
        try {
            return JSON.readTree(file.toFile());
        } catch (IOException error) {
            throw new IllegalStateException("Cannot read " + file, error);
        }
    }
}
