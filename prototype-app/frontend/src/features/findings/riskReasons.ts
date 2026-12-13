/**
 * Text for a finding's Risk reasons, matching the server's ticket wording (`FindingRiskReasons`):
 * "Risk 9.5: Severity HIGH +3, In CISA KEV +3, Internet-facing +2".
 */
import { optionLabel } from '../configurations/findingsScore/model';
import type { RiskReason } from './types';

function matchedValue(reason: RiskReason): string | null {
  const { actual } = reason;
  if (typeof actual === 'boolean') return actual ? null : 'no';
  if (typeof actual === 'string' && actual.toLowerCase() === 'true') return null;
  const operator = reason.operator ?? '';
  if (operator.startsWith('>') || operator.startsWith('<')) {
    return `${operator.replace('>=', '≥').replace('<=', '≤')} ${reason.value}`;
  }
  if (Array.isArray(actual)) return actual.map(String).join('/');
  return actual == null ? reason.value : String(actual);
}

/** The reason's label with its matched value, without points ("Severity HIGH", "EPSS ≥ 0.5", "In CISA KEV"). */
export function reasonLabel(reason: RiskReason): string {
  const value = matchedValue(reason);
  const label = optionLabel(reason.option);
  return value == null ? label : `${label} ${value}`;
}

/** Points or floor of a reason ("+3", "at least 10", "+2, at least 9"). */
export function reasonContribution(reason: RiskReason): string {
  const parts: string[] = [];
  if (reason.points > 0) parts.push(`+${reason.points}`);
  if (reason.floor != null) parts.push(`at least ${reason.floor}`);
  return parts.join(', ');
}

/** One-line summary for a tooltip or a ticket. */
export function riskSummary(score: number, reasons: RiskReason[] | undefined | null): string {
  const head = `Risk ${score.toFixed(1)}`;
  if (!reasons || reasons.length === 0) return `${head}: no rule matched`;
  return `${head}: ${reasons.map((reason) => `${reasonLabel(reason)} ${reasonContribution(reason)}`).join(', ')}`;
}
