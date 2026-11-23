import type { Finding } from './types';

export type SuppressionKind = 'RULE' | 'FALSE_POSITIVE' | 'DUPLICATE' | 'ACCEPTED_RISK' | 'DEFERRED';

/**
 * What kind of suppression a SUPPRESSED finding carries. The backend `exceptionType` decides; only a row with no type
 * (written before the type existed) falls back to the old reason prefix. A duplicate is a false positive whose reason
 * starts with "Duplicate".
 */
export function suppressionKind(f: Partial<Pick<Finding, 'suppressedByRuleId' | 'suppressionReason' | 'exceptionType'>>): SuppressionKind {
  if (f.suppressedByRuleId) return 'RULE';
  const reason = (f.suppressionReason ?? '').toUpperCase();
  if (f.exceptionType === 'FALSE_POSITIVE') return reason.startsWith('DUPLICATE') ? 'DUPLICATE' : 'FALSE_POSITIVE';
  if (f.exceptionType === 'ACCEPTED_RISK') return 'ACCEPTED_RISK';
  if (f.exceptionType === 'DEFERRED') return 'DEFERRED';
  if (reason.includes('FALSE_POSITIVE')) return 'FALSE_POSITIVE';
  if (reason.includes('DUPLICATE')) return 'DUPLICATE';
  return 'DEFERRED';
}

export const SUPPRESSION_KIND_LABEL: Record<SuppressionKind, string> = {
  RULE: 'Suppressed',
  FALSE_POSITIVE: 'False Positive',
  DUPLICATE: 'Duplicate',
  ACCEPTED_RISK: 'Accepted Risk',
  DEFERRED: 'Deferred',
};

/** False positives and duplicates have no expiry, so they show no deferral date. */
export function hasExpiry(kind: SuppressionKind): boolean {
  return kind === 'DEFERRED' || kind === 'ACCEPTED_RISK';
}

/** Days from now until `iso`, rounded up; negative once it has passed, null when there is no date. */
export function daysUntil(iso: string | null | undefined, now: number = Date.now()): number | null {
  if (!iso) return null;
  const at = new Date(iso).getTime();
  return Number.isNaN(at) ? null : Math.ceil((at - now) / 86_400_000);
}

/**
 * How a suppression ends: a false positive has no expiry and reopens on new evidence or by hand; a deferral or an
 * accepted risk reopens when its expiry passes.
 */
export function reopenStatus(kind: SuppressionKind, suppressedUntil: string | null | undefined, now: number = Date.now()): string {
  if (!hasExpiry(kind)) {
    return kind === 'RULE'
      ? 'Stays suppressed while the rule matches.'
      : 'No expiry. Reopens on new evidence or when reopened manually.';
  }
  const days = daysUntil(suppressedUntil, now);
  if (days == null) return 'No expiry recorded.';
  if (days < 0) return 'Expired. Reopens on the next expiry run.';
  return days === 0 ? 'Reopens today.' : `Reopens automatically in ${days} day${days === 1 ? '' : 's'}.`;
}
