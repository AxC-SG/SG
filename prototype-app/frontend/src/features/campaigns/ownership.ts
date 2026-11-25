import type { CampaignOutcome, CampaignOwnerAtAdd, CampaignOwnership } from './types';

/** One owner bucket of a campaign or PQC wave (Phase 0B §4.5): a team by ID, or Unowned, Conflict or Not recorded. */
export type OwnerBucket = {
  bucket: 'TEAM' | 'UNOWNED' | 'CONFLICT' | 'NOT_RECORDED' | string;
  teamId: string | null;
  teamName: string | null;
  members: number;
  activeRemaining: number;
  outcomes: Record<string, number>;
};

/** Label for an owner bucket; team names are joined by the server, so a rename changes only this label. */
export function ownerBucketLabel(bucket: Pick<OwnerBucket, 'bucket' | 'teamName'>): string {
  switch (bucket.bucket) {
    case 'TEAM': return bucket.teamName ?? 'Owned';
    case 'UNOWNED': return 'Unowned';
    case 'CONFLICT': return 'Conflict';
    default: return 'Not recorded';
  }
}

/**
 * Display label for a campaign member's current owner (Phase 0B §4.5): the team name, Unowned or Conflict. Team names
 * are joined by the server.
 */
export function campaignOwnerLabel(ownership: CampaignOwnership | null | undefined): string {
  if (!ownership) return 'Unowned';
  if (ownership.ownershipStatus === 'OWNED') return ownership.ownerTeamName ?? 'Owned';
  return ownership.ownershipStatus === 'CONFLICT' ? 'Conflict' : 'Unowned';
}

/** Label for the owner recorded when a member was added; a null status is a member added before the ledger. */
export function ownerAtAddLabel(owner: CampaignOwnerAtAdd | null | undefined): string {
  switch (owner?.status) {
    case 'OWNED': return owner.teamName ?? 'Owned';
    case 'UNOWNED': return 'Unowned';
    case 'CONFLICT': return 'Conflict';
    default: return 'Not recorded';
  }
}

export const CAMPAIGN_OUTCOMES: CampaignOutcome[] = [
  'OPEN', 'REOPENED', 'CAMPAIGN_EXCEPTED', 'REMEDIATED', 'SUPPRESSED', 'FALSE_POSITIVE', 'ACCEPTED_RISK', 'CLOSED_OTHER',
];

export function outcomeLabel(outcome: string): string {
  return outcome.replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase());
}
