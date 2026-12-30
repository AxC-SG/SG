package com.prototype.vulnwatch.aisecurity.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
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
        Map<String, JsonNode> newest = new TreeMap<>();
        for (JsonNode entry : read(PACKAGES.resolve("catalog.json")).path("policies")) {
            String id = entry.path("policyId").asText();
            String version = entry.path("version").asText();
            if (!newest.containsKey(id) || Arrays.compare(parts(version), parts(newest.get(id).path("version").asText())) > 0) {
                newest.put(id, read(PACKAGES.resolve(id).resolve(version + ".json")));
            }
        }
        List<String> refused = new ArrayList<>();
        newest.forEach((id, policy) -> {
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
        Map<String, JsonNode> facts = new HashMap<>();
        testCase.path("facts").fields().forEachRemaining(fact -> facts.put(fact.getKey(), fact.getValue()));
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
        for (JsonNode requirement : policy.path("requiredFacts")) {
            if (!facts.containsKey(requirement.path("factKey").asText())) return "NO_DECISION";
        }
        if (engine.evaluate(rule.path("predicate"), facts, parameters)) return "FAIL";
        return rule.path("passRequires").isObject() && !engine.evaluate(rule.path("passRequires"), facts, parameters)
                ? "NO_DECISION" : "PASS";
    }

    private static JsonNode read(Path file) {
        try {
            return JSON.readTree(file.toFile());
        } catch (IOException error) {
            throw new IllegalStateException("Cannot read " + file, error);
        }
    }
}
