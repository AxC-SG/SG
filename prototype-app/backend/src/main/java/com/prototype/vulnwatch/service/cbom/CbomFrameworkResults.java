package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * What each CBOM rule and each symmetric algorithm means for a framework such as NIST IR 8547 or NSA CNSA 2.0
 * ({@code cbom-policy/framework-results}). Which post-quantum algorithms a framework accepts stays in the rule
 * package ({@link CbomPqcEligibility}), so there is one answer for each algorithm. Nothing here affects readiness. The
 * rule {@code CBOM-PROFILE-NOT-ACCEPTED} reads the symmetric answers, so changing one needs a new rule package version;
 * otherwise CBOMs already checked keep their old findings.
 */
public record CbomFrameworkResults(int version, List<Framework> frameworks, Map<String, Map<String, Answer>> rules,
                                   List<SymmetricRow> symmetric) {

    /** CONDITIONAL: accepted only for a use the CBOM cannot show. NOT_COVERED: the framework says nothing about it. */
    public enum Result { ACCEPTED, NOT_ACCEPTED, CONDITIONAL, UNKNOWN, NOT_COVERED }

    /** {@code id} is also the ID of the policy profile that holds the framework's post-quantum algorithms. */
    public record Framework(String id, String name, String title, String source, String citationUrl) { }

    public record Answer(Result result, String reason) { }

    /** One rule's answer for one framework, as the rule list shows it. */
    public record RuleFramework(String frameworkId, String name, String title, Result result, String reason) { }

    record SymmetricRow(String family, Pattern when, Map<String, Answer> answers) { }

    public static final CbomFrameworkResults NONE = new CbomFrameworkResults(0, List.of(), Map.of(), List.of());

    public CbomFrameworkResults {
        frameworks = List.copyOf(frameworks);
        rules = Map.copyOf(rules);
        symmetric = List.copyOf(symmetric);
    }

    static CbomFrameworkResults parse(JsonNode node) {
        List<Framework> frameworks = new ArrayList<>();
        for (JsonNode f : node.path("frameworks")) {
            frameworks.add(new Framework(text(f, "id"), text(f, "name"), text(f, "title"), text(f, "source"), text(f, "citationUrl")));
        }
        if (frameworks.isEmpty()) throw new IllegalStateException("Framework results name no framework");
        Map<String, Map<String, Answer>> rules = new LinkedHashMap<>();
        for (JsonNode rule : node.path("rules")) {
            if (rules.put(text(rule, "ruleId"), answers(rule, frameworks)) != null) {
                throw new IllegalStateException("Framework results list rule " + text(rule, "ruleId") + " twice");
            }
        }
        List<SymmetricRow> symmetric = new ArrayList<>();
        for (JsonNode row : node.path("symmetricAlgorithms")) {
            String when = row.path("when").textValue();
            symmetric.add(new SymmetricRow(text(row, "family"), when == null ? null : Pattern.compile(when), answers(row, frameworks)));
        }
        return new CbomFrameworkResults(node.path("version").asInt(), frameworks, rules, symmetric);
    }

    /** Every row answers for every framework, so a framework added later cannot leave a silent gap. */
    private static Map<String, Answer> answers(JsonNode row, List<Framework> frameworks) {
        Map<String, Answer> answers = new LinkedHashMap<>();
        for (Framework framework : frameworks) {
            JsonNode answer = row.path("frameworks").path(framework.id());
            Result result = Result.valueOf(text(answer, "result"));
            String reason = answer.path("reason").textValue();
            if (result != Result.ACCEPTED && reason == null) throw new IllegalStateException("A framework result other than ACCEPTED needs a reason: " + row);
            answers.put(framework.id(), new Answer(result, reason));
        }
        return Map.copyOf(answers);
    }

    private static String text(JsonNode node, String field) {
        String value = node.path(field).textValue();
        if (value == null || value.isBlank()) throw new IllegalStateException("Framework results need " + field + ": " + node);
        return value;
    }

    Answer rule(String ruleId, String frameworkId) {
        return rules.getOrDefault(ruleId, Map.of()).getOrDefault(frameworkId, new Answer(Result.UNKNOWN, "no result is recorded for this rule"));
    }

    public List<RuleFramework> forRule(String ruleId) {
        return frameworks.stream().map(framework -> {
            Answer answer = rule(ruleId, framework.id());
            return new RuleFramework(framework.id(), framework.name(), framework.title(), answer.result(), answer.reason());
        }).toList();
    }

    /** The first matching row decides; one the table does not describe stays unknown. */
    Answer symmetric(String frameworkId, String family, String name, String parameterSet, Integer keySize) {
        String parameter = CbomAlgorithmIdentity.normalise(parameterSet);
        String bits = keySize != null ? keySize.toString() : parameter.matches("128|192|256") ? parameter : "";
        String text = CbomAlgorithmIdentity.normalise(name) + "|" + parameter + "|" + bits + "|";
        return symmetric.stream().filter(row -> row.family().equals(family) && (row.when() == null || row.when().matcher(text).find()))
                .findFirst().map(row -> row.answers().get(frameworkId))
                .orElse(new Answer(Result.UNKNOWN, "no result is recorded for this algorithm"));
    }
}
