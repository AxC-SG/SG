import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ownerNotificationText } from './ownerNotification';
import { OwnerNotificationStatus } from './OwnerNotificationStatus';
import type { FindingOwnerNotification } from './types';

const notification = (overrides: Partial<FindingOwnerNotification> = {}): FindingOwnerNotification => ({
  kind: 'MALICIOUS_PACKAGE', status: 'SENT', outcomeReason: null, ownerTeamId: 't1', ownerTeamName: 'Payments',
  attemptCount: 1, createdAt: '2026-12-12T10:00:00Z', completedAt: '2026-12-12T10:01:00Z', ...overrides,
});

describe('OwnerNotificationStatus', () => {
  afterEach(() => vi.restoreAllMocks());

  it('says the owner team was emailed', async () => {
    vi.spyOn(api, 'getFindingOwnerNotifications').mockResolvedValue([notification()]);
    renderWithProviders(<OwnerNotificationStatus findingId="f1" />);
    expect(await screen.findByTestId('owner-notification-status')).toHaveTextContent('Owner team Payments was emailed on');
  });

  it('names why the owner team was not emailed', () => {
    expect(ownerNotificationText(notification({ status: 'NOT_SENT', outcomeReason: 'EMAIL_NOT_CONFIGURED' })))
      .toBe('Owner team Payments was not emailed: email delivery is not configured.');
    expect(ownerNotificationText(notification({ status: 'NOT_SENT', outcomeReason: 'OWNER_UNOWNED', ownerTeamName: null })))
      .toBe('The owner team was not emailed: the finding has no owner team.');
    expect(ownerNotificationText(notification({ status: 'PENDING', completedAt: null })))
      .toBe('Owner team email pending: waiting for the owner team or retrying delivery.');
    expect(ownerNotificationText(undefined)).toBeNull();
  });

  it('shows nothing when no email was queued and says so when the status cannot be read', async () => {
    vi.spyOn(api, 'getFindingOwnerNotifications').mockResolvedValueOnce([]);
    const { unmount } = renderWithProviders(<OwnerNotificationStatus findingId="f1" />);
    await vi.waitFor(() => expect(api.getFindingOwnerNotifications).toHaveBeenCalled());
    expect(screen.queryByTestId('owner-notification-status')).not.toBeInTheDocument();
    unmount();

    vi.spyOn(api, 'getFindingOwnerNotifications').mockRejectedValue(new Error('down'));
    renderWithProviders(<OwnerNotificationStatus findingId="f2" />);
    expect(await screen.findByText('Owner team email status could not be loaded.')).toBeInTheDocument();
  });
});
