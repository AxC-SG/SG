import type { CanonicalAssetEdge, CanonicalAssetMember } from './types';

const RULE_LABEL: Record<string, string> = {
  H1: 'Same cloud instance ID',
  H2: 'CMDB object ID matches the cloud instance ID',
  H3: 'Same serial number',
  H4: 'Same BIOS UUID',
  H5: 'Same hostname and MAC address',
  H6: 'Same FQDN and private IP',
  H7: 'Same hostname and private IP',
  H8: 'Same MAC address and private IP',
  I1: 'Same image digest',
  R1: 'Same repository',
  MANUAL: 'Linked by an administrator'
};

const READER_LABEL: Record<string, { label: string; description: string }> = {
  INVENTORY_HOSTS: { label: 'Host list', description: 'Inventory → Hosts shows one row per real host.' },
  ASSET_COUNTS: { label: 'Affected-asset counts', description: 'CVE records count real hosts, not source records.' },
  FINDINGS_GROUPING: { label: 'Findings grouping', description: 'Findings open grouped by host and vulnerability.' },
  SLA: { label: 'SLA', description: 'One SLA clock per host and vulnerability, from the earliest first-seen.' },
  OWNERSHIP: { label: 'Ownership', description: 'A grouped host takes the owner from its highest-priority source.' },
  TICKETS: { label: 'Tickets', description: 'A second source of the same host and vulnerability joins the existing ticket.' },
  CAMPAIGNS: { label: 'Campaigns', description: 'Campaigns show real-host counts beside source counts.' }
};

export function readerLabel(reader: string): { label: string; description: string } {
  return READER_LABEL[reader] ?? { label: reader, description: '' };
}

const REVIEW_KIND_LABEL: Record<string, string> = {
  CONFLICT: 'Conflict',
  SUGGESTION: 'Suggested link',
  OVERSIZE: 'Key shared too widely',
  SAME_SOURCE: 'Two records from one source'
};

export function reviewKindLabel(kind: string): string {
  return REVIEW_KIND_LABEL[kind] ?? kind;
}

/** A one-line explanation of a review item's evidence. */
export function reviewReason(evidence: Record<string, unknown>): string {
  const reason = String(evidence.reason ?? '');
  if (reason === 'WEAK_KEY_MATCH') {
    const values = (evidence.matchedValues ?? {}) as Record<string, unknown>;
    return `${ruleLabel(String(evidence.rule))}: ${Object.values(values).join(' + ')}`;
  }
  if (reason === 'CONFLICTING_VALUES') return `Different ${String(evidence.property)} values: ${(evidence.values as unknown[] ?? []).join(', ')}`;
  if (reason === 'KEY_SHARED_BY_TOO_MANY_ASSETS') return `${String(evidence.value)} is reported by ${String(evidence.assetCount)} assets`;
  if (reason === 'GROUP_TOO_LARGE') return `${String(evidence.size)} assets would form one group (limit ${String(evidence.limit)})`;
  if (reason === 'TWO_MEMBERS_FROM_ONE_SOURCE') return `Two records from ${String(evidence.source)}`;
  if (reason === 'BLOCKED_PAIR') return 'An administrator kept two of these apart';
  return reason || 'Needs review';
}

export function ruleLabel(rule: string): string {
  return RULE_LABEL[rule] ?? rule;
}

/** Why a member is linked: the rules on its edges, with the value they matched. */
export function linkReasons(member: CanonicalAssetMember, edges: CanonicalAssetEdge[]): string[] {
  const reasons = new Set<string>();
  for (const edge of edges) {
    if (edge.leftAssetId !== member.assetId && edge.rightAssetId !== member.assetId) continue;
    const value = Object.values(edge.matchedValues ?? {}).find((v) => typeof v === 'string');
    reasons.add(value ? `${ruleLabel(edge.rule)} (${value})` : ruleLabel(edge.rule));
  }
  if (reasons.size === 0 && member.linkedBy === 'MANUAL') reasons.add(ruleLabel('MANUAL'));
  return [...reasons];
}
