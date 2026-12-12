import type { CanonicalAssetEdge, CanonicalAssetMember } from './types';

const RULE_LABEL: Record<string, string> = {
  H1: 'Same cloud instance ID',
  H2: 'CMDB object ID matches the cloud instance ID',
  H3: 'Same serial number',
  MANUAL: 'Linked by an administrator'
};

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
