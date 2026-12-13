import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DEFAULT_FINDINGS_SCORE_CONFIG_JSON } from '../defaults';
import {
  parseRules,
  SAMPLE_FINDINGS,
  SCORE_OPTION_GROUPS,
  scoreRules,
  serializeRules,
  validateRules,
} from './model';

// The server's recommended preset and option list, read from the backend sources (vitest runs from frontend/).
const backend = join(process.cwd(), '..', 'backend', 'src', 'main', 'java', 'com', 'prototype', 'vulnwatch');
const presetsJava = readFileSync(join(backend, 'domain', 'RiskPolicyPresets.java'), 'utf8');
const attributesJava = readFileSync(join(backend, 'service', 'FindingRiskAttributes.java'), 'utf8');
const serverPreset = JSON.parse(presetsJava.split('"""')[1]) as unknown;

const recommended = parseRules(DEFAULT_FINDINGS_SCORE_CONFIG_JSON);

describe('Findings Score model', () => {
  it('keeps the offline preset identical to the server preset', () => {
    expect(JSON.parse(DEFAULT_FINDINGS_SCORE_CONFIG_JSON)).toEqual(serverPreset);
  });

  it('offers exactly the options the server accepts', () => {
    const block = attributesJava.slice(attributesJava.indexOf('OPTIONS ='), attributesJava.indexOf(')));'));
    const serverOptions = Array.from(block.matchAll(/"([A-Z_]+\.[A-Za-z]+)"/g)).map((m) => m[1]).sort();
    const editorOptions = SCORE_OPTION_GROUPS.flatMap((g) => g.options.map((o) => `${g.table}.${o.column}`)).sort();
    expect(editorOptions).toEqual(serverOptions);
  });

  it('scores the plan worked examples with the recommended configuration', () => {
    const cve = scoreRules(recommended, SAMPLE_FINDINGS.cve.attributes);
    expect(cve.score).toBe(9.5);
    // Strongest first: points descending (severity and KEV tie at 3, kept in rule order).
    expect(cve.reasons.map((r) => [r.option, r.points])).toEqual([
      ['VULNERABILITY.severity', 3], ['VULNERABILITY.isInKev', 3], ['ASSET.internetFacing', 2], ['AI_CONTEXT.secretAccess', 1.5],
    ]);
    expect(scoreRules(recommended, SAMPLE_FINDINGS.ai.attributes).score).toBe(6.5);
    // The same HIGH CVE with no context scores 3.
    expect(scoreRules(recommended, { 'VULNERABILITY.severity': 'HIGH' }).score).toBe(3);
  });

  it('caps at 10, applies floors and ignores unknown values', () => {
    const rules = parseRules(JSON.stringify([
      { table: 'VULNERABILITY', column: 'cvssScore', values: [{ operator: '>=', value: '7', operator2: '<', value2: '9', points: 6 }] },
      { table: 'VULNERABILITY', column: 'isInKev', values: [{ operator: '=', value: 'true', points: 6 }] },
      { table: 'SOFTWARE', column: 'malicious', values: [{ operator: '=', value: 'true', floor: 10 }] },
      { table: 'FINDING', column: 'framework', values: [{ operator: 'is', value: 'owasp-llm-top-10', points: 1 }] },
    ]));
    expect(scoreRules(rules, { 'VULNERABILITY.cvssScore': 8, 'VULNERABILITY.isInKev': true }).score).toBe(10);
    expect(scoreRules(rules, { 'VULNERABILITY.cvssScore': 9.5 }).score).toBe(0);
    const malicious = scoreRules(rules, { 'SOFTWARE.malicious': true });
    expect(malicious.score).toBe(10);
    expect(malicious.reasons[0]).toMatchObject({ option: 'SOFTWARE.malicious', points: 0, floor: 10 });
    // A list matches when any item does, case-insensitively, like the server.
    expect(scoreRules(rules, { 'FINDING.framework': ['NIST-AI-RMF', 'OWASP-LLM-TOP-10'] }).score).toBe(1);
    expect(scoreRules(rules, {}).reasons).toEqual([]);
  });

  it('rejects what the server would reject', () => {
    expect(validateRules(recommended)).toEqual([]);
    expect(validateRules([{ table: 'VULNERABILITY', column: 'exploitExists', values: [{ operator: '=', value: 'true', points: 1 }] }]))
      .toEqual(['VULNERABILITY.exploitExists is not a scoring option.']);
    expect(validateRules([{ table: 'VULNERABILITY', column: 'isInKev', values: [{ operator: '=', value: 'true' }] }]))
      .toEqual(['In CISA KEV has a condition with no points or floor.']);
    expect(validateRules([{ table: 'VULNERABILITY', column: 'isInKev', values: [{ operator: '=', value: 'true', points: 12 }] }]))
      .toEqual(['In CISA KEV: points and floors are between 0 and 10.']);
    expect(validateRules([{ table: 'VULNERABILITY', column: 'cvssScore', values: [{ operator: '>=', value: ' ', points: 1 }] }]))
      .toEqual(['CVSS has a condition without a value.']);
  });

  it('round-trips a configuration without fractional weights', () => {
    expect(JSON.parse(serializeRules(recommended))).toEqual(serverPreset);
    const legacy = parseRules(JSON.stringify([{ table: 'VULNERABILITY', column: 'isInKev', values: [{ operator: '=', value: 'true', weight: 0.2 }] }]));
    expect(serializeRules(legacy)).not.toContain('weight');
    expect(parseRules('not json')).toEqual([]);
  });
});
