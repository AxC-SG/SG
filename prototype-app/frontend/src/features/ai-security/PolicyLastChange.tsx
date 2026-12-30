import { formatDate } from '../cve-workbench/formatting';
import type { AiGridCatalogPolicy } from './types';

/** Who last paused or resumed a policy, when and why. Nothing when a release set the value: only a person gives a reason. */
export function PolicyLastChange({ policy }: { policy: AiGridCatalogPolicy }) {
  if (!policy.changeReason) return null;
  return (
    <>
      {policy.paused ? 'Paused' : 'Resumed'} by {policy.updatedBy}, {formatDate(policy.updatedAt ?? undefined)}
      <br /><small>{policy.changeReason}</small>
    </>
  );
}
