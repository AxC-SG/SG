package com.prototype.vulnwatch.domain;

/**
 * Built-in policy presets that should be visible on a fresh tenant without
 * requiring the user to create their first rule from scratch.
 */
public final class RiskPolicyPresets {

    /**
     * Recommended Findings Score configuration (points model): severity of the CVE or the AI rule, exploitation
     * (KEV, EPSS), where the affected thing sits (internet-facing, exposure path, secrets, sensitive data, outside
     * agents, privileged identity, autonomous execution), business criticality and end of life. A malicious package
     * always scores 10. Severity is two columns because a finding has either a CVE severity or an AI rule severity.
     */
    public static final String DEFAULT_FINDINGS_SCORE_CONFIG_JSON = """
            [
              {
                "table": "VULNERABILITY",
                "column": "severity",
                "values": [
                  { "operator": "is", "value": "CRITICAL", "points": 4 },
                  { "operator": "is", "value": "HIGH", "points": 3 },
                  { "operator": "is", "value": "MEDIUM", "points": 2 },
                  { "operator": "is", "value": "LOW", "points": 1 }
                ]
              },
              {
                "table": "FINDING",
                "column": "ruleSeverity",
                "values": [
                  { "operator": "is", "value": "CRITICAL", "points": 4 },
                  { "operator": "is", "value": "HIGH", "points": 3 },
                  { "operator": "is", "value": "MEDIUM", "points": 2 },
                  { "operator": "is", "value": "LOW", "points": 1 }
                ]
              },
              {
                "table": "VULNERABILITY",
                "column": "isInKev",
                "values": [
                  { "operator": "=", "value": "true", "points": 3 }
                ]
              },
              {
                "table": "VULNERABILITY",
                "column": "epssScore",
                "values": [
                  { "operator": ">=", "value": "0.5", "points": 2 },
                  { "operator": ">=", "value": "0.1", "points": 1 }
                ]
              },
              {
                "table": "ASSET",
                "column": "internetFacing",
                "values": [
                  { "operator": "=", "value": "true", "points": 2 }
                ]
              },
              {
                "table": "AI_CONTEXT",
                "column": "onValidatedExposurePath",
                "values": [
                  { "operator": "=", "value": "true", "points": 2 }
                ]
              },
              {
                "table": "AI_CONTEXT",
                "column": "secretAccess",
                "values": [
                  { "operator": "=", "value": "true", "points": 1.5 }
                ]
              },
              {
                "table": "AI_CONTEXT",
                "column": "sensitiveData",
                "values": [
                  { "operator": "=", "value": "true", "points": 1.5 }
                ]
              },
              {
                "table": "AI_CONTEXT",
                "column": "externalFacingAgent",
                "values": [
                  { "operator": "=", "value": "true", "points": 1 }
                ]
              },
              {
                "table": "AI_CONTEXT",
                "column": "privilegedIdentity",
                "values": [
                  { "operator": "=", "value": "true", "points": 1 }
                ]
              },
              {
                "table": "AI_CONTEXT",
                "column": "autonomousExecution",
                "values": [
                  { "operator": "=", "value": "true", "points": 0.5 }
                ]
              },
              {
                "table": "ASSET",
                "column": "businessCriticality",
                "values": [
                  { "operator": "is", "value": "CRITICAL", "points": 1 },
                  { "operator": "is", "value": "HIGH", "points": 0.5 }
                ]
              },
              {
                "table": "SOFTWARE",
                "column": "isEol",
                "values": [
                  { "operator": "=", "value": "true", "points": 0.5 }
                ]
              },
              {
                "table": "SOFTWARE",
                "column": "malicious",
                "values": [
                  { "operator": "=", "value": "true", "floor": 10 }
                ]
              }
            ]
            """.trim();

    private RiskPolicyPresets() {
    }
}
