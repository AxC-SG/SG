/**
 * Findings Score configuration: the rule options, the points model and a browser copy of the server scorer
 * (`FindingsScoreService.score`) for the editor's simulator. The stored Risk on each finding always comes from the
 * server; this copy only previews a configuration before it is saved.
 *
 * Points model: per rule (option) the highest matching condition's points count; rules add up; Risk = min(10, total),
 * raised to the highest matching floor. An attribute a finding does not have matches no condition.
 */
import type { RiskReason } from '../../findings/types';

export type ValueType = 'numeric' | 'boolean' | 'enum' | 'string' | 'list';

export type ScoreCondition = {
  operator: string;
  value: string;
  /** Optional second bound, AND-ed with the first (numeric ranges). */
  operator2?: string;
  value2?: string;
  points?: number;
  floor?: number;
};

export type ScoreRule = {
  table: string;
  column: string;
  values: ScoreCondition[];
};

export type ScoreOption = {
  column: string;
  label: string;
  type: ValueType;
  /** Allowed values of an enum option. */
  values?: string[];
  hint?: string;
};

export type ScoreOptionGroup = {
  table: string;
  label: string;
  options: ScoreOption[];
};

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

/** Every option the server accepts (`FindingRiskAttributes.OPTIONS`), grouped as the editor shows them. */
export const SCORE_OPTION_GROUPS: ScoreOptionGroup[] = [
  {
    table: 'VULNERABILITY',
    label: 'Vulnerability',
    options: [
      { column: 'severity', label: 'Severity', type: 'enum', values: SEVERITIES, hint: 'CVE severity (or an override)' },
      { column: 'cvssScore', label: 'CVSS', type: 'numeric' },
      { column: 'epssScore', label: 'EPSS', type: 'numeric', hint: 'Probability of exploitation, 0–1' },
      { column: 'isInKev', label: 'In CISA KEV', type: 'boolean' },
      { column: 'attackVector', label: 'Attack vector', type: 'enum', values: ['NETWORK', 'ADJACENT_NETWORK', 'LOCAL', 'PHYSICAL'] },
      { column: 'attackComplexity', label: 'Attack complexity', type: 'enum', values: ['LOW', 'HIGH'] },
      { column: 'privilegesRequired', label: 'Privileges required', type: 'enum', values: ['NONE', 'LOW', 'HIGH'] },
      { column: 'userInteraction', label: 'User interaction', type: 'enum', values: ['NONE', 'REQUIRED'] },
      { column: 'scope', label: 'Scope', type: 'enum', values: ['UNCHANGED', 'CHANGED'] },
      { column: 'vulnStatus', label: 'Vulnerability status', type: 'string' },
    ],
  },
  {
    table: 'ASSET',
    label: 'Asset',
    options: [
      { column: 'businessCriticality', label: 'Business criticality', type: 'enum', values: SEVERITIES },
      { column: 'internetFacing', label: 'Internet-facing', type: 'boolean', hint: 'Known today through AI context only' },
      { column: 'environment', label: 'Environment', type: 'string' },
      { column: 'assetType', label: 'Asset type', type: 'string' },
      { column: 'status', label: 'Asset status', type: 'string' },
      { column: 'owner', label: 'Owner team', type: 'string', hint: 'The resolved owner team' },
      { column: 'region', label: 'Region', type: 'string' },
      { column: 'cloudProvider', label: 'Cloud provider', type: 'string' },
    ],
  },
  {
    table: 'SOFTWARE',
    label: 'Software',
    options: [
      { column: 'malicious', label: 'Malicious package', type: 'boolean' },
      { column: 'isEol', label: 'End-of-life software', type: 'boolean' },
      {
        column: 'aiSoftwareClass', label: 'AI software', type: 'enum',
        values: ['AI_GATEWAY', 'MODEL_SERVING', 'AI_FRAMEWORK', 'VECTOR_DATABASE', 'MCP', 'CODING_AGENT'],
      },
      { column: 'name', label: 'Software', type: 'string' },
      { column: 'version', label: 'Version', type: 'string' },
      { column: 'vendor', label: 'Vendor', type: 'string' },
      { column: 'packageType', label: 'Package type', type: 'string' },
      { column: 'language', label: 'Language', type: 'string' },
      { column: 'purl', label: 'Package URL', type: 'string' },
    ],
  },
  {
    table: 'AI_CONTEXT',
    label: 'AI context',
    options: [
      { column: 'internetReachable', label: 'Internet-reachable', type: 'boolean' },
      { column: 'publicAccessConfigured', label: 'Public access configured', type: 'boolean' },
      { column: 'secretAccess', label: 'Secret access', type: 'boolean' },
      { column: 'sensitiveData', label: 'Sensitive data', type: 'boolean' },
      { column: 'externalFacingAgent', label: 'External-facing agent', type: 'boolean' },
      { column: 'autonomousExecution', label: 'Autonomous execution', type: 'boolean' },
      { column: 'privilegedIdentity', label: 'Privileged identity', type: 'boolean' },
      { column: 'onValidatedExposurePath', label: 'On a validated exposure path', type: 'boolean' },
      { column: 'exposurePathSeverity', label: 'Exposure path severity', type: 'enum', values: SEVERITIES },
    ],
  },
  {
    table: 'FINDING',
    label: 'Finding',
    options: [
      { column: 'kind', label: 'Finding kind', type: 'enum', values: ['VULNERABILITY', 'AI_POSTURE', 'AI_EXPOSURE', 'CRYPTO'] },
      { column: 'ruleSeverity', label: 'AI rule severity', type: 'enum', values: SEVERITIES },
      { column: 'framework', label: 'Framework', type: 'list', hint: 'For example OWASP-LLM-TOP-10' },
    ],
  },
];

/** Soft limit of the editor; the server rejects more rules (`FindingsScoreService.MAX_COLUMN_RULES`). */
export const MAX_SCORE_RULES = 30;
export const MAX_POINTS = 10;

const OPTIONS_BY_KEY = new Map<string, { group: ScoreOptionGroup; option: ScoreOption }>(
  SCORE_OPTION_GROUPS.flatMap((group) => group.options.map((option) => [`${group.table}.${option.column}`, { group, option }] as const)),
);

export function findOption(table: string, column: string): ScoreOption | undefined {
  return OPTIONS_BY_KEY.get(`${table}.${column}`)?.option;
}

/** Human label of an option key (`TABLE.column`), as the editor and the Risk reasons name it. */
export function optionLabel(option: string): string {
  return OPTIONS_BY_KEY.get(option)?.option.label ?? option;
}

export const NUMERIC_OPERATORS = ['>=', '>', '<=', '<', '=', '!='];
const TEXT_OPERATORS = ['contains', 'not contains', 'is', 'is not'];
const CHOICE_OPERATORS = ['is', 'is not'];

export function operatorsFor(type: ValueType): string[] {
  if (type === 'numeric') return NUMERIC_OPERATORS;
  if (type === 'boolean') return ['='];
  if (type === 'string') return TEXT_OPERATORS;
  return CHOICE_OPERATORS;
}

export function operatorLabel(operator: string): string {
  if (operator === '=') return 'is';
  return operator;
}

/** A new condition for an option: the first allowed value, one point. */
export function newCondition(option: ScoreOption): ScoreCondition {
  if (option.type === 'boolean') return { operator: '=', value: 'true', points: 1 };
  if (option.type === 'numeric') return { operator: '>=', value: '', points: 1 };
  if (option.type === 'enum') return { operator: 'is', value: option.values?.[0] ?? '', points: 1 };
  return { operator: 'is', value: '', points: 1 };
}

/** Reads a stored configuration; anything that is not a list of rules reads as no rules. */
export function parseRules(json: string | undefined | null): ScoreRule[] {
  if (!json) return [];
  try {
    const parsed: unknown = JSON.parse(json);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((rule): rule is ScoreRule => typeof rule === 'object' && rule != null && Array.isArray((rule as ScoreRule).values))
      .map((rule) => ({
        table: String(rule.table),
        column: String(rule.column),
        values: rule.values.map((condition) => {
          const next: ScoreCondition = { operator: String(condition.operator ?? ''), value: String(condition.value ?? '') };
          if (condition.operator2) {
            next.operator2 = String(condition.operator2);
            next.value2 = condition.value2 == null ? '' : String(condition.value2);
          }
          if (typeof condition.points === 'number') next.points = condition.points;
          if (typeof condition.floor === 'number') next.floor = condition.floor;
          return next;
        }),
      }));
  } catch {
    return [];
  }
}

/** Writes rules in the stored shape, without empty optional fields. */
export function serializeRules(rules: ScoreRule[]): string {
  return JSON.stringify(rules.map((rule) => ({
    table: rule.table,
    column: rule.column,
    values: rule.values.map((condition) => {
      const out: ScoreCondition = { operator: condition.operator, value: condition.value };
      // A second bound being typed keeps its operator with a blank value; the server ignores it until filled.
      if (condition.operator2) {
        out.operator2 = condition.operator2;
        out.value2 = condition.value2 ?? '';
      }
      if (condition.points != null && condition.points > 0) out.points = condition.points;
      if (condition.floor != null && condition.floor > 0) out.floor = condition.floor;
      return out;
    }),
  })));
}

/** The problems the server would reject the configuration for (`FindingsScoreService.validateConfig`). */
export function validateRules(rules: ScoreRule[]): string[] {
  const errors: string[] = [];
  if (rules.length > MAX_SCORE_RULES) errors.push(`Use at most ${MAX_SCORE_RULES} rules.`);
  for (const rule of rules) {
    const option = findOption(rule.table, rule.column);
    const name = option?.label ?? `${rule.table}.${rule.column}`;
    if (!option) {
      errors.push(`${name} is not a scoring option.`);
      continue;
    }
    if (rule.values.length === 0) errors.push(`${name} needs at least one condition.`);
    for (const condition of rule.values) {
      if (!condition.value.trim()) errors.push(`${name} has a condition without a value.`);
      const points = condition.points ?? 0;
      const floor = condition.floor ?? 0;
      if (points < 0 || points > MAX_POINTS || floor < 0 || floor > MAX_POINTS) {
        errors.push(`${name}: points and floors are between 0 and ${MAX_POINTS}.`);
      } else if (points <= 0 && floor <= 0) {
        errors.push(`${name} has a condition with no points or floor.`);
      }
    }
  }
  return Array.from(new Set(errors));
}

// ── Scorer (mirror of FindingsScoreService.score) ───────────────────────────

const NEGATIVE_OPERATORS = new Set(['!=', 'not contains', 'is not']);

function evaluate(operator: string, ruleValue: string, actual: unknown): boolean {
  if (actual == null) return false;
  if (Array.isArray(actual)) {
    if (actual.length === 0) return false;
    return NEGATIVE_OPERATORS.has(operator.trim().toLowerCase())
      ? actual.every((item) => evaluate(operator, ruleValue, item))
      : actual.some((item) => evaluate(operator, ruleValue, item));
  }
  const op = operator.trim().toLowerCase();
  const attr = String(actual).trim();
  const rule = ruleValue.trim();
  if (['>', '<', '>=', '<=', '=', '!='].includes(op)) {
    const a = Number(attr);
    const r = Number(rule);
    if (attr === '' || rule === '' || Number.isNaN(a) || Number.isNaN(r)) {
      if (op === '=') return attr.toLowerCase() === rule.toLowerCase();
      if (op === '!=') return attr.toLowerCase() !== rule.toLowerCase();
      return false;
    }
    switch (op) {
      case '>': return a > r;
      case '<': return a < r;
      case '>=': return a >= r;
      case '<=': return a <= r;
      case '=': return a === r;
      default: return a !== r;
    }
  }
  if (op === 'contains') return attr.toLowerCase().includes(rule.toLowerCase());
  if (op === 'not contains') return !attr.toLowerCase().includes(rule.toLowerCase());
  if (op === 'is' || op === 'exact match') return attr.toLowerCase() === rule.toLowerCase();
  if (op === 'is not') return attr.toLowerCase() !== rule.toLowerCase();
  return false;
}

function conditionMatches(condition: ScoreCondition, actual: unknown): boolean {
  if (!condition.operator) return false;
  const first = evaluate(condition.operator, condition.value, actual);
  const second = !condition.operator2 || condition.value2 == null || condition.value2.trim() === ''
    || evaluate(condition.operator2, condition.value2, actual);
  return first && second;
}

export type ScoreResult = { score: number; reasons: RiskReason[] };

/** Risk and its reasons for the attribute values (`TABLE.column` → value; absent = unknown). */
export function scoreRules(rules: ScoreRule[], attributes: Record<string, unknown>): ScoreResult {
  let total = 0;
  let floor = 0;
  const reasons: RiskReason[] = [];
  for (const rule of rules) {
    if (!rule.table || !rule.column || rule.values.length === 0) continue;
    const option = `${rule.table}.${rule.column}`;
    const actual = attributes[option];
    let bestPoints: ScoreCondition | null = null;
    let bestFloor: ScoreCondition | null = null;
    for (const condition of rule.values) {
      if (!conditionMatches(condition, actual)) continue;
      const points = condition.points ?? 0;
      if (points > 0 && (bestPoints == null || points > (bestPoints.points ?? 0))) bestPoints = condition;
      if (condition.floor != null && condition.floor > 0 && (bestFloor == null || condition.floor > (bestFloor.floor ?? 0))) {
        bestFloor = condition;
      }
    }
    if (bestPoints) {
      total += bestPoints.points ?? 0;
      reasons.push({
        option, operator: bestPoints.operator, value: bestPoints.value, actual,
        points: bestPoints.points ?? 0, floor: bestPoints === bestFloor ? bestFloor.floor ?? null : null,
      });
    }
    if (bestFloor) {
      floor = Math.max(floor, bestFloor.floor ?? 0);
      if (bestFloor !== bestPoints) {
        reasons.push({ option, operator: bestFloor.operator, value: bestFloor.value, actual, points: 0, floor: bestFloor.floor ?? null });
      }
    }
  }
  reasons.sort((a, b) => ((b.floor ?? 0) - (a.floor ?? 0)) || (b.points - a.points));
  const score = Math.min(10, Math.max(total, floor));
  return { score: Math.round(score * 100) / 100, reasons };
}

// ── Simulator samples ───────────────────────────────────────────────────────

export type SampleKey = 'cve' | 'ai';

/**
 * Two sample findings for the simulator. With the recommended configuration they score as the plan's worked
 * examples: the CVE 9.5 (HIGH, KEV, internet-reachable, secret access) and the AI policy violation 6.5 (HIGH,
 * internet-reachable, sensitive data).
 */
export const SAMPLE_FINDINGS: Record<SampleKey, { label: string; description: string; attributes: Record<string, unknown> }> = {
  cve: {
    label: 'CVE on AI software',
    description: 'A HIGH CVE in CISA KEV on an internet-reachable AI gateway that holds secrets.',
    attributes: {
      'FINDING.kind': 'VULNERABILITY',
      'VULNERABILITY.severity': 'HIGH',
      'VULNERABILITY.cvssScore': 8.1,
      'VULNERABILITY.epssScore': 0.04,
      'VULNERABILITY.isInKev': true,
      'VULNERABILITY.attackVector': 'NETWORK',
      'SOFTWARE.name': 'litellm',
      'SOFTWARE.version': '1.40.0',
      'SOFTWARE.packageType': 'pypi',
      'SOFTWARE.aiSoftwareClass': 'AI_GATEWAY',
      'SOFTWARE.malicious': false,
      'SOFTWARE.isEol': false,
      'ASSET.internetFacing': true,
      'AI_CONTEXT.internetReachable': true,
      'AI_CONTEXT.secretAccess': true,
    },
  },
  ai: {
    label: 'AI policy violation',
    description: 'A HIGH AI Grid policy violation on an internet-reachable system with sensitive data.',
    attributes: {
      'FINDING.kind': 'AI_POSTURE',
      'FINDING.ruleSeverity': 'HIGH',
      'FINDING.framework': ['OWASP-LLM-TOP-10'],
      'ASSET.internetFacing': true,
      'AI_CONTEXT.internetReachable': true,
      'AI_CONTEXT.sensitiveData': true,
    },
  },
};
