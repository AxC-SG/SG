import type { FindingOwnerNotification } from './types';

const REASONS: Record<NonNullable<FindingOwnerNotification['outcomeReason']>, string> = {
  FINDING_CLOSED: 'the finding was closed before it was sent',
  OWNER_UNOWNED: 'the finding has no owner team',
  OWNER_CONFLICT: "the finding's ownership is in conflict",
  EMAIL_NOT_CONFIGURED: 'email delivery is not configured',
  TENANT_KEY_NOT_READY: 'tenant encryption is not ready, so the team address cannot be read',
  TEAM_HAS_NO_ADDRESS: 'the owner team has no notification address',
  PROVIDER_REJECTED: 'the email provider rejected the message',
  PROVIDER_NO_ANSWER: 'the email provider did not confirm delivery',
};

/** One sentence saying whether the owner team was emailed about this finding; nothing when no email was queued. */
export function ownerNotificationText(notification: FindingOwnerNotification | undefined): string | null {
  if (!notification) return null;
  const team = notification.ownerTeamName ? `Owner team ${notification.ownerTeamName}` : 'The owner team';
  switch (notification.status) {
    case 'SENT':
      return `${team} was emailed${notification.completedAt ? ` on ${new Date(notification.completedAt).toLocaleString()}` : ''}.`;
    case 'PENDING':
    case 'PROCESSING':
      return 'Owner team email pending: waiting for the owner team or retrying delivery.';
    default:
      return `${team} was not emailed: ${notification.outcomeReason ? REASONS[notification.outcomeReason] : 'unknown reason'}.`;
  }
}
