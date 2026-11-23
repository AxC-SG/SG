import type { TicketRoutingSource } from '../connect/types';
import type { FindingTicketAttempt } from '../cbom/types';
import type { OwnershipSummary } from '../../types/ownership';
import type { ActorContext } from '../auth/types';
import { canCreateTickets } from '../auth/roles';

export const MAX_OVERRIDE_REASON = 500;

/** Tickets that were really raised: they carry a key and did not come back as an error or failure. */
export function countCreatedTickets(tickets: ReadonlyArray<{ ticketKey?: string | null; status?: string | null }>): number {
  return tickets.filter((t) => !!t.ticketKey && !/^(error|fail)/i.test(t.status ?? '')).length;
}

/** A finding can get a ticket here only while it is open, has none yet and the actor may create tickets. */
export function canCreateFindingTicket(actor: ActorContext | null, status: string, incidentId?: string | null): boolean {
  return status === 'OPEN' && !incidentId && canCreateTickets(actor);
}

export function routingSourceLabel(source: TicketRoutingSource | FindingTicketAttempt['routingSource'] | null | undefined): string {
  switch (source) {
    case 'TEAM_MAPPING': return 'Team mapping';
    case 'TENANT_DEFAULT': return 'Tenant default group';
    case 'USER_SELECTED': return 'Selected by a user';
    case 'OVERRIDE': return 'Override';
    case 'LEGACY': return 'Existing routing';
    default: return 'Not recorded';
  }
}

/**
 * True when the owner team changed after the latest successful ticket was raised. Only canonical values on both sides
 * count: a legacy attempt or a pending-migration finding never produces a note (Phase 0B §4.9).
 */
export function ownerChangedSinceTicket(
  attempts: FindingTicketAttempt[] | undefined,
  ownership: Pick<OwnershipSummary, 'authorityState' | 'ownershipStatus' | 'ownerTeamId'> | undefined,
): boolean {
  if (ownership?.authorityState !== 'CANONICAL' || ownership.ownershipStatus !== 'OWNED' || !ownership.ownerTeamId) return false;
  const latest = (attempts ?? [])
    .filter((attempt) => attempt.outcome === 'SUCCEEDED')
    .sort((a, b) => b.attemptedAt.localeCompare(a.attemptedAt))[0];
  return !!latest?.ownerTeamId && latest.ownerTeamId !== ownership.ownerTeamId;
}
