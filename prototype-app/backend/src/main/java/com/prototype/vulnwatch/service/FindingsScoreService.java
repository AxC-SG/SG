package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.OrgCveRecord;
import com.prototype.vulnwatch.domain.Vulnerability;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Evaluates the tenant's Findings Score configuration against a finding and returns its Risk (0–10) with the rules
 * that set it.
 *
 * <p>The configuration is a JSON array of column rules:
 * <pre>
 * [
 *   { "table": "VULNERABILITY", "column": "severity",
 *     "values": [ { "operator": "is", "value": "CRITICAL", "points": 4 },
 *                 { "operator": "is", "value": "HIGH",     "points": 3 } ] },
 *   { "table": "SOFTWARE", "column": "malicious",
 *     "values": [ { "operator": "=", "value": "true", "floor": 10 } ] }
 * ]
 * </pre>
 *
 * <p>Per column the highest matching points count; columns add up; Risk = min(10, total), raised to the highest
 * matching floor. An attribute the finding does not have matches no rule.
 */
@Service
public class FindingsScoreService {

    /** Soft limit for the editor; a configuration with more column rules is rejected. */
    public static final int MAX_COLUMN_RULES = 30;
    static final Set<String> OPERATORS = Set.of(">", "<", ">=", "<=", "=", "!=", "contains", "not contains",
            "exact match", "is", "is not");
    private static final Set<String> NEGATIVE_OPERATORS = Set.of("!=", "not contains", "is not");
    private static final Set<String> RULE_FIELDS = Set.of("table", "column", "values");
    private static final Set<String> CONDITION_FIELDS = Set.of("operator", "value", "operator2", "value2", "points",
            "floor");

    private final ObjectMapper objectMapper;

    public FindingsScoreService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    /** Evaluates the configuration against the attributes and returns Risk with its reasons. */
    public FindingRisk score(String findingsScoreConfig, FindingRiskAttributes attributes) {
        List<ColumnRule> rules = parseRules(findingsScoreConfig);
        if (rules == null) {
            return FindingRisk.NONE;
        }
        double total = 0.0;
        double floor = 0.0;
        List<FindingRisk.Reason> reasons = new ArrayList<>();
        for (ColumnRule rule : rules) {
            if (rule.table() == null || rule.column() == null
                    || rule.values() == null || rule.values().isEmpty()) {
                continue;
            }
            String option = rule.table() + "." + rule.column();
            Object actual = attributes.get(option);
            ValueCondition bestPoints = null;
            ValueCondition bestFloor = null;
            for (ValueCondition vc : rule.values()) {
                if (!matches(vc, actual)) {
                    continue;
                }
                if (vc.pointsOrZero() > 0 && (bestPoints == null || vc.pointsOrZero() > bestPoints.pointsOrZero())) {
                    bestPoints = vc;
                }
                if (vc.floor() != null && vc.floor() > 0
                        && (bestFloor == null || vc.floor() > bestFloor.floor())) {
                    bestFloor = vc;
                }
            }
            if (bestPoints != null) {
                total += bestPoints.pointsOrZero();
                reasons.add(new FindingRisk.Reason(option, bestPoints.operator(), bestPoints.value(), actual,
                        bestPoints.pointsOrZero(), bestPoints == bestFloor ? bestFloor.floor() : null));
            }
            if (bestFloor != null) {
                floor = Math.max(floor, bestFloor.floor());
                if (bestFloor != bestPoints) {
                    reasons.add(new FindingRisk.Reason(option, bestFloor.operator(), bestFloor.value(), actual,
                            0.0, bestFloor.floor()));
                }
            }
        }
        reasons.sort(Comparator
                .comparingDouble((FindingRisk.Reason r) -> r.floor() == null ? 0.0 : r.floor()).reversed()
                .thenComparing(Comparator.comparingDouble(FindingRisk.Reason::points).reversed()));
        double score = Math.min(10.0, Math.max(total, floor));
        return new FindingRisk(Math.round(score * 100.0) / 100.0, reasons);
    }

    /** The attributes a finding has from its own parts (vulnerability, asset, component, kind). */
    public FindingRiskAttributes attributes(Finding finding) {
        return FindingRiskAttributes.builder()
                .vulnerability(finding.getVulnerability(), finding.getSeverityOverride())
                .asset(finding.getAsset())
                .component(finding.getComponent())
                .findingKind(finding.getFindingKind())
                .build();
    }

    /**
     * Rejects a configuration the scorer would not apply as written: unknown options, operators or fields
     * (including the retired fractional {@code weight}), points or floors outside 0–10, conditions that add
     * nothing, or more than {@link #MAX_COLUMN_RULES} column rules.
     */
    public void validateConfig(String findingsScoreConfig) {
        if (findingsScoreConfig == null || findingsScoreConfig.isBlank()) {
            return;
        }
        JsonNode root;
        try {
            root = objectMapper.readTree(findingsScoreConfig);
        } catch (Exception e) {
            throw new IllegalArgumentException("Findings Score configuration is not valid JSON");
        }
        if (!root.isArray()) {
            throw new IllegalArgumentException("Findings Score configuration must be a list of rules");
        }
        if (root.size() > MAX_COLUMN_RULES) {
            throw new IllegalArgumentException("Findings Score configuration has more than " + MAX_COLUMN_RULES
                    + " rules");
        }
        for (JsonNode rule : root) {
            requireOnlyFields(rule, RULE_FIELDS, "rule");
            String option = rule.path("table").asText("") + "." + rule.path("column").asText("");
            if (!FindingRiskAttributes.OPTIONS.contains(option)) {
                throw new IllegalArgumentException("Unknown Findings Score option: " + option);
            }
            JsonNode values = rule.path("values");
            if (!values.isArray() || values.isEmpty()) {
                throw new IllegalArgumentException("Rule " + option + " needs at least one condition");
            }
            for (JsonNode condition : values) {
                requireOnlyFields(condition, CONDITION_FIELDS, "condition of " + option);
                requireOperator(condition.path("operator").asText(null), option);
                if (!condition.path("value").isValueNode() || condition.path("value").asText().isBlank()) {
                    throw new IllegalArgumentException("Rule " + option + " has a condition without a value");
                }
                if (condition.hasNonNull("operator2")) {
                    requireOperator(condition.path("operator2").asText(), option);
                }
                double points = number(condition, "points", option);
                double floor = number(condition, "floor", option);
                if (points <= 0 && floor <= 0) {
                    throw new IllegalArgumentException("Rule " + option + " has a condition with no points or floor");
                }
            }
        }
    }

    /** Compares two configurations as JSON (stored jsonb comes back with its own spacing). */
    public boolean sameConfig(String left, String right) {
        if (java.util.Objects.equals(left, right)) return true;
        try {
            return left != null && right != null && objectMapper.readTree(left).equals(objectMapper.readTree(right));
        } catch (Exception e) {
            return false;
        }
    }

    private void requireOnlyFields(JsonNode node, Set<String> allowed, String what) {
        if (!node.isObject()) {
            throw new IllegalArgumentException("Findings Score " + what + " must be an object");
        }
        node.fieldNames().forEachRemaining(name -> {
            if (!allowed.contains(name)) {
                throw new IllegalArgumentException("Unknown field '" + name + "' in Findings Score " + what);
            }
        });
    }

    private void requireOperator(String operator, String option) {
        if (operator == null || !OPERATORS.contains(operator.trim().toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException("Rule " + option + " has an unknown operator: " + operator);
        }
    }

    private double number(JsonNode condition, String field, String option) {
        JsonNode node = condition.path(field);
        if (node.isMissingNode() || node.isNull()) {
            return 0.0;
        }
        if (!node.isNumber() || node.asDouble() < 0 || node.asDouble() > 10) {
            throw new IllegalArgumentException("Rule " + option + " has " + field + " outside 0–10");
        }
        return node.asDouble();
    }

    private List<ColumnRule> parseRules(String findingsScoreConfig) {
        if (findingsScoreConfig == null || findingsScoreConfig.isBlank()) {
            return null;
        }
        String trimmed = findingsScoreConfig.trim();
        if ("[]".equals(trimmed) || "null".equals(trimmed)) {
            return null;
        }
        try {
            List<ColumnRule> rules = objectMapper.readValue(findingsScoreConfig, new TypeReference<>() {});
            return (rules == null || rules.isEmpty()) ? null : rules;
        } catch (Exception ignored) {
            return null;
        }
    }

    private boolean matches(ValueCondition vc, Object actual) {
        if (vc.operator() == null || vc.value() == null) {
            return false;
        }
        boolean first = evaluateCondition(vc.operator(), vc.value(), actual);
        boolean second = vc.operator2() == null || vc.value2() == null || vc.value2().isBlank()
                || evaluateCondition(vc.operator2(), vc.value2(), actual);
        return first && second;
    }

    private boolean evaluateCondition(String operator, String ruleValue, Object attrValue) {
        if (attrValue == null) {
            return false;
        }
        if (attrValue instanceof Collection<?> items) {
            // A list (for example FINDING.framework) matches a positive condition when any item matches,
            // and a negative one when every item does.
            if (items.isEmpty()) return false;
            boolean negative = NEGATIVE_OPERATORS.contains(operator.trim().toLowerCase(Locale.ROOT));
            return negative
                    ? items.stream().allMatch(item -> evaluateCondition(operator, ruleValue, item))
                    : items.stream().anyMatch(item -> evaluateCondition(operator, ruleValue, item));
        }
        String op = operator.trim().toLowerCase(Locale.ROOT);
        String attrStr = String.valueOf(attrValue).trim();
        String ruleStr = ruleValue.trim();

        return switch (op) {
            case ">", "<", ">=", "<=", "=", "!=" -> {
                double numAttr;
                double numRule;
                try {
                    numAttr = Double.parseDouble(attrStr);
                    numRule = Double.parseDouble(ruleStr);
                } catch (NumberFormatException e) {
                    // Non-numeric value — fall back to string equality for = and !=
                    if (op.equals("=")) yield attrStr.equalsIgnoreCase(ruleStr);
                    if (op.equals("!=")) yield !attrStr.equalsIgnoreCase(ruleStr);
                    yield false;
                }
                yield switch (op) {
                    case ">" -> numAttr > numRule;
                    case "<" -> numAttr < numRule;
                    case ">=" -> numAttr >= numRule;
                    case "<=" -> numAttr <= numRule;
                    case "=" -> Double.compare(numAttr, numRule) == 0;
                    case "!=" -> Double.compare(numAttr, numRule) != 0;
                    default -> false;
                };
            }
            case "contains" ->
                    attrStr.toLowerCase(Locale.ROOT).contains(ruleStr.toLowerCase(Locale.ROOT));
            case "not contains" ->
                    !attrStr.toLowerCase(Locale.ROOT).contains(ruleStr.toLowerCase(Locale.ROOT));
            case "exact match", "is" -> attrStr.equalsIgnoreCase(ruleStr);
            case "is not" -> !attrStr.equalsIgnoreCase(ruleStr);
            default -> false;
        };
    }

    /**
     * Evaluates suppression-rule conditions (table/column/operator/value, no weight) against a
     * finding. The conditionLogic ("AND"/"OR") controls how multiple conditions are combined.
     */
    public boolean matchesSuppressionConditions(
            String conditionsJson, String conditionLogic, Finding finding) {
        if (conditionsJson == null || conditionsJson.isBlank()) {
            return false;
        }
        List<java.util.Map<String, Object>> conditions;
        try {
            conditions = objectMapper.readValue(conditionsJson, new TypeReference<>() {});
        } catch (Exception ignored) {
            return false;
        }
        if (conditions == null || conditions.isEmpty()) {
            return false;
        }
        Map<String, Object> attrs = attributes(finding).asMap();
        boolean isAnd = !"OR".equalsIgnoreCase(conditionLogic);
        for (java.util.Map<String, Object> cond : conditions) {
            String table    = (String) cond.get("table");
            String column   = (String) cond.get("column");
            String operator = (String) cond.get("operator");
            String value    = cond.get("value") != null ? cond.get("value").toString() : null;
            if (table == null || column == null || operator == null || value == null) continue;
            Object attrValue = attrs.get(table + "." + column);
            boolean matches = evaluateCondition(operator, value, attrValue);
            if (isAnd && !matches) return false;
            if (!isAnd && matches) return true;
        }
        return isAnd;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ColumnRule(String table, String column, List<ValueCondition> values) {}

    /**
     * Evaluates suppression-rule conditions against an OrgCveRecord.
     * For SOFTWARE table conditions, packageNames is checked — the condition
     * matches if ANY package name in the list satisfies the condition.
     */
    public boolean matchesCveSuppressionConditions(
            String conditionsJson, String conditionLogic, OrgCveRecord record, List<String> packageNames) {
        if (conditionsJson == null || conditionsJson.isBlank()) return false;
        List<java.util.Map<String, Object>> conditions;
        try {
            conditions = objectMapper.readValue(conditionsJson, new TypeReference<>() {});
        } catch (Exception e) {
            return false;
        }
        if (conditions.isEmpty()) return false;

        Map<String, Object> attrs = new LinkedHashMap<>();
        attrs.put("VULNERABILITY.severity", record.getSeverity());
        attrs.put("VULNERABILITY.cvssScore", record.getCvssScore());
        attrs.put("VULNERABILITY.epssScore", record.getEpssScore());
        attrs.put("VULNERABILITY.isInKev", record.isInKev());
        if (record.getVulnerability() != null) {
            Vulnerability v = record.getVulnerability();
            attrs.put("VULNERABILITY.attackVector", v.getAttackVector());
            attrs.put("VULNERABILITY.attackComplexity", v.getAttackComplexity());
            attrs.put("VULNERABILITY.privilegesRequired", v.getPrivilegesRequired());
            attrs.put("VULNERABILITY.userInteraction", v.getUserInteraction());
            attrs.put("VULNERABILITY.scope", v.getScope());
            attrs.put("VULNERABILITY.vulnStatus", v.getVulnStatus());
        }

        boolean isAnd = !"OR".equalsIgnoreCase(conditionLogic);
        for (Map<String, Object> cond : conditions) {
            String table    = String.valueOf(cond.getOrDefault("table", "")).toUpperCase(Locale.ROOT);
            String column   = String.valueOf(cond.getOrDefault("column", ""));
            String operator = String.valueOf(cond.getOrDefault("operator", ""));
            String value    = String.valueOf(cond.getOrDefault("value", ""));

            boolean matches;
            if ("SOFTWARE".equals(table)) {
                // For SOFTWARE conditions on CVE records, check if any matched package satisfies
                if ("name".equalsIgnoreCase(column) && packageNames != null && !packageNames.isEmpty()) {
                    final String op = operator;
                    final String val = value;
                    matches = packageNames.stream().anyMatch(p -> evaluateCondition(op, val, p));
                } else {
                    matches = false;
                }
            } else {
                Object attrValue = attrs.get(table + "." + column);
                matches = evaluateCondition(operator, value, attrValue);
            }

            if (isAnd && !matches) return false;
            if (!isAnd && matches) return true;
        }
        return isAnd;
    }

    /**
     * One condition of a column rule: points it adds, a floor it sets, or both. When {@code operator2} and
     * {@code value2} are both non-blank the two bounds are AND-ed (range condition), e.g. {@code >= 6 AND <= 8}.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ValueCondition(
            String operator, String value,
            String operator2, String value2,
            Double points, Double floor
    ) {
        double pointsOrZero() {
            return points == null ? 0.0 : points;
        }
    }
}
