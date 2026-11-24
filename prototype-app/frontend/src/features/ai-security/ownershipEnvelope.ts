import type { AiOwnershipEnvelope } from './types';

/** True when the envelope carries a resolved (canonical) owner model; legacy rows are pending migration. */
export function isCanonicalEnvelope(ownership: AiOwnershipEnvelope | null | undefined): boolean {
  return ownership?.authorityState === 'CANONICAL';
}

const SOURCE_LABELS: Record<string, string> = {
  MANUAL: 'Manual', CMDB: 'CMDB', CLOUD_TAG: 'Cloud tag', IAC: 'Infrastructure as code', RULE: 'Rule', ENTRA: 'Entra', OKTA: 'Okta',
};

/** Source label for the ownership-source column; a raw kind we do not know is title-cased rather than hidden. */
export function ownershipSourceLabel(source: string | null | undefined): string {
  if (!source) return '—';
  return SOURCE_LABELS[source] ?? source.charAt(0) + source.slice(1).toLowerCase().replace(/_/g, ' ');
}
