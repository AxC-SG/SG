import { describe, expect, it } from 'vitest';
import { daysUntil, reopenStatus } from './suppressionKind';

const NOW = Date.parse('2026-11-23T00:00:00Z');

describe('reopenStatus', () => {
  it('says a false positive has no expiry and reopens on new evidence or by hand', () => {
    expect(reopenStatus('FALSE_POSITIVE', null, NOW)).toMatch(/No expiry\. Reopens on new evidence/);
    expect(reopenStatus('DUPLICATE', undefined, NOW)).toMatch(/No expiry/);
  });

  it('counts the days to a deferral or accepted risk expiry', () => {
    expect(reopenStatus('DEFERRED', '2026-11-30T00:00:00Z', NOW)).toBe('Reopens automatically in 7 days.');
    expect(reopenStatus('ACCEPTED_RISK', '2026-11-24T00:00:00Z', NOW)).toBe('Reopens automatically in 1 day.');
    expect(reopenStatus('DEFERRED', '2026-11-23T00:00:00Z', NOW)).toBe('Reopens today.');
  });

  it('flags an expired exception that has not reopened yet', () => {
    expect(reopenStatus('DEFERRED', '2026-11-01T00:00:00Z', NOW)).toMatch(/^Expired\./);
  });

  it('handles a missing or unparsable expiry', () => {
    expect(reopenStatus('ACCEPTED_RISK', null, NOW)).toBe('No expiry recorded.');
    expect(daysUntil('not a date', NOW)).toBeNull();
  });

  it('keeps a rule suppression in force while the rule matches', () => {
    expect(reopenStatus('RULE', null, NOW)).toMatch(/while the rule matches/);
  });
});
