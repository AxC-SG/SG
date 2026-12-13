import { useQuery } from '@tanstack/react-query';
import { api } from '../../api/client';
import { ownerNotificationText } from './ownerNotification';

/** Owner-team email status for a malicious-package finding; a read failure says so in one line. */
export function OwnerNotificationStatus({ findingId }: { findingId: string }) {
  const query = useQuery({
    queryKey: ['finding-owner-notifications', findingId],
    queryFn: () => api.getFindingOwnerNotifications(findingId),
    staleTime: 60_000,
  });
  if (query.isError) {
    return <p className="field-hint" data-testid="owner-notification-status" style={{ margin: '6px 0' }}>Owner team email status could not be loaded.</p>;
  }
  const text = ownerNotificationText(query.data?.[0]);
  if (!text) return null;
  const sent = query.data?.[0]?.status === 'SENT';
  return <p className={sent ? 'panel-caption' : 'field-hint'} data-testid="owner-notification-status" style={{ margin: '6px 0' }}>{text}</p>;
}
