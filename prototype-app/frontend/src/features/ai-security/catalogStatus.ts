import type { AiGridCatalogPolicy } from './types';

export type CatalogStatus = 'LIVE' | 'PAUSED' | 'DRAFT' | 'RETIRED';

/**
 * What the policy does now: live for every tenant, paused for every tenant, not live yet, or withdrawn. A draft can be paused
 * too (`policy.paused`); it stays a draft here, because resuming it does not start it.
 */
export function catalogStatus(policy: Pick<AiGridCatalogPolicy, 'lifecycle' | 'paused'>): CatalogStatus {
  if (policy.lifecycle === 'RETIRED') return 'RETIRED';
  if (policy.lifecycle !== 'PUBLISHED') return 'DRAFT';
  return policy.paused ? 'PAUSED' : 'LIVE';
}

const STATUS_CLASS: Record<CatalogStatus, string> = {
  LIVE: 'policy-status policy-status--available',
  PAUSED: 'policy-status policy-status--paused',
  DRAFT: 'policy-status policy-status--preview',
  RETIRED: 'policy-status policy-status--retired',
};

export function catalogStatusClass(status: CatalogStatus): string {
  return STATUS_CLASS[status];
}
