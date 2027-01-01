import { describe, expect, it } from 'vitest';
import type { BomComponentSummaryItem } from '../../api/client';
import { groupLifecycleValue, lifecycleExplanation, lifecycleTooltip, lifecycleValue } from './lifecycle';

type Lifecycle = NonNullable<BomComponentSummaryItem['packageLifecycle']>;
const item = (overrides: Partial<BomComponentSummaryItem> = {}) => ({
  componentId: 'c', version: '1.0.0', ecosystem: 'npm', isEol: false, eolDate: null, eolStatus: 'UNKNOWN', ...overrides,
}) as BomComponentSummaryItem;
const signals = (...list: Lifecycle['signals']): Lifecycle => ({
  signals: list, deprecationMessage: 'Moved', repository: 'github.com/a/b', repositoryCheckedAt: '2026-08-24', latestVersion: '3.0.0', latestReleaseDate: '2020-01-01', checkedAt: '2026-12-25',
});

describe('lifecycle values', () => {
  it('puts official data before package signals, and the most serious signal first', () => {
    expect(lifecycleValue(item({ isEol: true, packageLifecycle: signals('DEPRECATED') }))).toBe('EOL');
    expect(lifecycleValue(item({ eolStatus: 'SUPPORTED', packageLifecycle: signals('DEPRECATED') }))).toBe('Not EOL');
    expect(lifecycleValue(item({ packageLifecycle: signals('DEPRECATED', 'ARCHIVED', 'NO_RECENT_RELEASE', 'OUTDATED') }))).toBe('Deprecated');
    expect(lifecycleValue(item({ packageLifecycle: signals('ARCHIVED', 'OUTDATED') }))).toBe('Archived');
    expect(lifecycleValue(item({ packageLifecycle: signals('NO_RECENT_RELEASE', 'OUTDATED') }))).toBe('No recent release');
    expect(lifecycleValue(item({ packageLifecycle: signals('OUTDATED') }))).toBe('Outdated');
    expect(lifecycleValue(item({ packageLifecycle: signals() }))).toBe('Unknown');
    expect(lifecycleValue(item())).toBe('Unknown');
    expect(lifecycleValue(item({ ecosystem: 'crypto', eolStatus: 'NOT_APPLICABLE' }))).toBe('Not applicable');
  });

  it('shows the most serious value of a group and never lets one supported version vouch for the rest', () => {
    const supported = item({ eolStatus: 'SUPPORTED' });
    expect(groupLifecycleValue([supported, item()])).toBe('Unknown');
    expect(groupLifecycleValue([supported, item({ packageLifecycle: signals('OUTDATED') })])).toBe('Outdated');
    expect(groupLifecycleValue([item({ packageLifecycle: signals('DEPRECATED') }), item({ isEol: true })])).toBe('EOL');
    expect(groupLifecycleValue([supported, supported])).toBe('Not EOL');
  });

  it('explains the source, the dates and the signals that lost to the official value', () => {
    const text = lifecycleExplanation(item({ eolStatus: 'SUPPORTED', eolDate: '2027-06-01', eolSource: { product: 'react', cycle: '18', checkedAt: '2026-12-31T11:42:00Z' }, packageLifecycle: signals('DEPRECATED', 'ARCHIVED', 'NO_RECENT_RELEASE') }));
    for (const part of ['it ends on 2027-06-01', 'endoflife.date (react 18), checked 2026-12-31', 'Deprecated by its maintainer: Moved', 'github.com/a/b (scanned 2026-08-24)', 'was on 2020-01-01', 'deps.dev, checked 2026-12-25', 'not an end-of-life statement']) expect(text).toContain(part);
    expect(lifecycleExplanation(item())).toContain('not confirmed as a public package');
    expect(lifecycleExplanation(item({ packageLifecycle: signals() }))).toContain('No deprecation');
    expect(lifecycleExplanation(item({ packageLifecycle: signals() }))).not.toContain('Matched by name');
    expect(lifecycleExplanation(item({ packageLifecycle: { ...signals('DEPRECATED'), matchedByVersion: true } }))).toContain('Matched by name and version');
  });

  it('limits a long version list and points to the component', () => {
    const members = Array.from({ length: 10 }, (_, index) => item({ componentId: `${index}`, version: `${index}.0.0` }));
    expect(lifecycleTooltip(members)).toContain('2 more. Open the component');
    expect(lifecycleTooltip([item(), item({ componentId: 'other-app' })])).toBe(lifecycleExplanation(item()));
  });
});
