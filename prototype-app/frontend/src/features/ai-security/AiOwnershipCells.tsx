import type { AiOwnershipEnvelope } from './types';
import { findingOwnershipStatus } from '../ownership/resolvedOwnership';
import { isCanonicalEnvelope, ownershipSourceLabel } from './ownershipEnvelope';

/** Owner team cell. Legacy rows are never shown as Unowned; a canonical row without a team says why. */
export function AiOwnerTeamCell({ ownership }: { ownership: AiOwnershipEnvelope | null | undefined }) {
  if (!isCanonicalEnvelope(ownership)) return <span className="panel-caption">Pending migration</span>;
  if (ownership?.ownershipStatus === 'OWNED') return <>{ownership.ownerTeam ?? 'Unknown team'}</>;
  if (ownership?.ownershipStatus === 'CONFLICT') return <>Ownership conflict</>;
  if (ownership?.ownershipStatus === 'UNOWNED') {
    return <>{'No owner team'}{ownership.reason ? <small>{ownership.reason}</small> : null}</>;
  }
  return <span className="panel-caption">Refreshing ownership</span>;
}

export function AiOwnershipStatusCell({ ownership }: { ownership: AiOwnershipEnvelope | null | undefined }) {
  const status = findingOwnershipStatus(ownership);
  return <span className={status.className}>{status.label}</span>;
}

export function AiOwnershipSourceCell({ ownership }: { ownership: AiOwnershipEnvelope | null | undefined }) {
  return <>{isCanonicalEnvelope(ownership) && ownership?.ownershipStatus === 'OWNED' ? ownershipSourceLabel(ownership.ownerSource) : '—'}</>;
}

/** Column headers matching the three cells above. */
export function AiOwnershipHeaders() {
  return <><th>Owner team</th><th>Ownership status</th><th>Ownership source</th></>;
}

export function AiOwnershipCells({ ownership }: { ownership: AiOwnershipEnvelope | null | undefined }) {
  return <>
    <td><AiOwnerTeamCell ownership={ownership} /></td>
    <td><AiOwnershipStatusCell ownership={ownership} /></td>
    <td><AiOwnershipSourceCell ownership={ownership} /></td>
  </>;
}
