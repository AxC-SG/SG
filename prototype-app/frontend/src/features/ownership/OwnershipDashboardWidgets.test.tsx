import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ExceptionsByTeamWidget } from './ExceptionsByTeamWidget';
import { OwnershipCoverageWidget } from './OwnershipCoverageWidget';

describe('ownership dashboard widgets', () => {
  afterEach(() => vi.restoreAllMocks());

  it('widgetShowsUnownedNotNullChecks', async () => {
    vi.spyOn(api, 'getOwnershipCoverage').mockResolvedValue({
      authorityState: 'CANONICAL', owned: 5, unowned: 0, conflict: 0, unlinked: 3, refreshing: 0
    });
    renderWithProviders(<OwnershipCoverageWidget />);
    const unowned = (await screen.findByText('Unowned')).closest('.stat-card') as HTMLElement;
    // Zero unowned is a real figure, and an item that is not linked yet is counted apart from it.
    expect(unowned).toHaveTextContent('0');
    const unlinked = screen.getByText('Not linked yet').closest('.stat-card') as HTMLElement;
    expect(unlinked).toHaveTextContent('3');
    expect(screen.getByText('Owned').closest('.stat-card')).toHaveTextContent('5');
  });

  it('coverage widget asks the server for the selected consumer', async () => {
    const spy = vi.spyOn(api, 'getOwnershipCoverage').mockResolvedValue({
      authorityState: 'LEGACY_PENDING_MIGRATION', owned: 0, unowned: 1, conflict: 0, unlinked: 0, refreshing: 0
    });
    renderWithProviders(<OwnershipCoverageWidget />);
    await screen.findByText('Unowned');
    expect(screen.getByText(/legacy model/i)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Coverage consumer'), { target: { value: 'AI' } });
    await waitFor(() => expect(spy).toHaveBeenLastCalledWith('AI', {}));
  });

  it('exceptions widget groups by current owner team and type, with an unowned bucket', async () => {
    vi.spyOn(api, 'getOwnershipExceptionsByTeam').mockResolvedValue({
      authorityState: 'CANONICAL',
      rows: [
        { teamId: 't1', teamName: 'Payments', exceptionType: 'DEFERRED', count: 2 },
        { teamId: 't1', teamName: 'Payments', exceptionType: 'FALSE_POSITIVE', count: 1 },
        { teamId: null, teamName: null, exceptionType: 'ACCEPTED_RISK', count: 4 }
      ]
    });
    renderWithProviders(<ExceptionsByTeamWidget />);
    const payments = (await screen.findByText('Payments')).closest('tr') as HTMLElement;
    expect(payments).toHaveTextContent(/Payments\s*2\s*1\s*0/);
    expect(screen.getByText('No owner team').closest('tr')).toHaveTextContent(/No owner team\s*0\s*0\s*4/);
  });

  it('exceptions widget says so while ownership is not canonical', async () => {
    vi.spyOn(api, 'getOwnershipExceptionsByTeam').mockResolvedValue({ authorityState: 'LEGACY_PENDING_MIGRATION', rows: [] });
    renderWithProviders(<ExceptionsByTeamWidget />);
    expect(await screen.findByText(/once finding ownership is canonical/i)).toBeInTheDocument();
  });
});
