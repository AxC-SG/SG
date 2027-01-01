import { api } from '../../api/client';
import type { PauseChange } from '../platform-policies/LastChange';
import type { Pausable } from '../platform-policies/usePauseForAllTenants';
import { catalogStatus } from './catalogStatus';
import type { AiGridCatalogPolicy } from './types';

/** What a pause or resume does. A draft is not running, so resuming one does not start it. */
function effect(policies: AiGridCatalogPolicy[], paused: boolean): string {
  const many = policies.length > 1;
  const drafts = policies.filter((policy) => catalogStatus(policy) === 'DRAFT').length;
  const main = paused
    ? `${many ? 'They' : 'It'} will stop being checked in every tenant. Open findings are deferred, not marked as fixed.`
    : `${many ? 'They' : 'It'} will be checked again and the findings that still apply are restored, except where a tenant turned the policy off.`;
  if (drafts === 0) return main;
  const draftNote = paused ? 'stay off when a release makes them live' : 'stay off until a release makes them live';
  if (drafts < policies.length) return `${main} ${drafts} of them ${drafts === 1 ? 'is a draft' : 'are drafts'}: drafts ${draftNote}.`;
  return many ? `They are drafts, so they are not running now. They ${draftNote}.`
    : `It is a draft, so it is not running now. It ${draftNote.replace('stay', 'stays').replace('them', 'it')}.`;
}

export const AI_POLICY_PAUSE: Pausable<AiGridCatalogPolicy> = {
  noun: ['policy', 'policies'],
  queryKey: 'platform-ai-grid-policies',
  describe: (policy) => ({ id: policy.policyId, name: policy.name, severity: policy.severity }),
  save: (ids, paused, reason) => api.setPlatformAiGridPoliciesPaused(ids, paused, reason),
  effect,
};

/** Null when a release set the value: only a person gives a reason. */
export function policyLastChange(policy: AiGridCatalogPolicy): PauseChange | null {
  return policy.changeReason ? { paused: policy.paused, by: policy.updatedBy, at: policy.updatedAt, reason: policy.changeReason } : null;
}
