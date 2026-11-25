import type { CampaignMember } from './types';

/** Owner movement since a member was added (Phase 0B §4.5): a change from the owner recorded at add is flagged. */
export function OwnerChangeIndicator({ member }: { member: Pick<CampaignMember, 'ownershipChanged'> }) {
  if (member.ownershipChanged) {
    return <span className="status-pill status-open" title="The owner team differs from the owner recorded when the finding was added">Owner changed</span>;
  }
  return null;
}
