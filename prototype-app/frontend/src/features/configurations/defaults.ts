/**
 * Offline fallback of the recommended Findings Score configuration (points model). The server's copy
 * (`RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON`, returned as `recommendedFindingsScoreConfig`) is the one
 * "Reset to recommended" applies; this one is shown only when the configuration API is unavailable.
 */
const levels = (points: [number, number, number, number]) => ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
  .map((value, index) => ({ operator: 'is', value, points: points[index] }));
const flag = (table: string, column: string, points: number) => ({
  table, column, values: [{ operator: '=', value: 'true', points }],
});

export const DEFAULT_FINDINGS_SCORE_CONFIG_JSON = JSON.stringify([
  { table: 'VULNERABILITY', column: 'severity', values: levels([4, 3, 2, 1]) },
  { table: 'FINDING', column: 'ruleSeverity', values: levels([4, 3, 2, 1]) },
  flag('VULNERABILITY', 'isInKev', 3),
  {
    table: 'VULNERABILITY', column: 'epssScore',
    values: [{ operator: '>=', value: '0.5', points: 2 }, { operator: '>=', value: '0.1', points: 1 }],
  },
  flag('ASSET', 'internetFacing', 2),
  flag('AI_CONTEXT', 'onValidatedExposurePath', 2),
  flag('AI_CONTEXT', 'secretAccess', 1.5),
  flag('AI_CONTEXT', 'sensitiveData', 1.5),
  flag('AI_CONTEXT', 'externalFacingAgent', 1),
  flag('AI_CONTEXT', 'privilegedIdentity', 1),
  flag('AI_CONTEXT', 'autonomousExecution', 0.5),
  {
    table: 'ASSET', column: 'businessCriticality',
    values: [{ operator: 'is', value: 'CRITICAL', points: 1 }, { operator: 'is', value: 'HIGH', points: 0.5 }],
  },
  flag('SOFTWARE', 'isEol', 0.5),
  { table: 'SOFTWARE', column: 'malicious', values: [{ operator: '=', value: 'true', floor: 10 }] },
]);

export const DEFAULT_AUTO_FINDING_RULES_STORAGE_KEY = 'auto_finding_rules_v1';

export const DEFAULT_AUTO_FINDING_RULES = [
  {
    id: 'default-critical-applicable',
    name: 'Critical and Applicable',
    enabled: true,
    investigate: true,
    createFindings: true,
    createServiceNowIncident: false,
    cveConditions: [
      { id: 'default-critical-applicable-cond-1', column: 'cvssScore', operator: '>=', value: '9' },
    ],
    softwareScope: 'ALL',
    selectedSoftware: [],
    assetScope: 'ALL',
    assetTags: '',
    findingType: 'CVE_ASSET',
    scheduleHours: '24',
  },
] as const;
