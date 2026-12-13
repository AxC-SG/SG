import { describe, expect, it } from 'vitest';
import type { BomComponentSummaryItem } from '../../api/client';
import { isVulnerableComponent } from './componentSecurity';
const row = (changes: Partial<BomComponentSummaryItem>) => ({ totalCveCount: 0, findingCount: 0, correlationState: 'UNCHECKED', ...changes } as BomComponentSummaryItem);
describe('cross-BOM vulnerable classification', () => {
  it('uses applicable CVEs or linked findings for every BOM type, not the number of findings', () => {
    for (const type of ['SBOM', 'CBOM', 'AI_BOM']) expect(isVulnerableComponent(row({ bomTypes: [type], findingCount: 3 }))).toBe(true);
    expect(isVulnerableComponent(row({ totalCveCount: 2, correlationState: 'APPLICABLE' }))).toBe(true);
    expect(isVulnerableComponent(row({ vulnerable: true }))).toBe(true);
  });
  it('does not infer vulnerability from advisory references, declarations or unknown evidence', () => {
    expect(isVulnerableComponent(row({ totalCveCount: 2, correlationState: 'DOCUMENT_LINK' }))).toBe(false);
    expect(isVulnerableComponent(row({ bomTypes: ['AI_BOM'], correlationState: 'UNKNOWN' }))).toBe(false);
    expect(isVulnerableComponent(row({ vulnerable: false }))).toBe(false);
  });
});
