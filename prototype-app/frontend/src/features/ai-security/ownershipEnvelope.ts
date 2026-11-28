import type { AiOwnershipEnvelope } from './types';

/** True when the row carries an ownership envelope. */
export function hasOwnershipEnvelope(ownership: AiOwnershipEnvelope | null | undefined): ownership is AiOwnershipEnvelope {
  return ownership != null;
}

/** The canonical claim source kinds (tenant V22 `ownership_claim_source_kind_check`). */
const SOURCE_LABELS: Record<string, string> = {
  MANUAL: 'Manual', SERVICENOW: 'ServiceNow', AWS: 'AWS', GCP: 'GCP', AI_GRID: 'AI Grid', ENTRA: 'Entra', OKTA: 'Okta',
};

/** Source label for the ownership-source column; a raw kind we do not know is title-cased rather than hidden. */
export function ownershipSourceLabel(source: string | null | undefined): string {
  if (!source) return '—';
  return SOURCE_LABELS[source] ?? source.charAt(0) + source.slice(1).toLowerCase().replace(/_/g, ' ');
}
