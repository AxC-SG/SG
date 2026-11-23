import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { CampaignExceptionForm } from './CampaignExceptionForm';
import type { CampaignMember } from './types';

function member(overrides: Partial<CampaignMember> = {}): CampaignMember {
  return {
    findingId: 'f-1', displayId: 'F-100', title: 'OpenSSL overflow', findingKind: 'VULNERABILITY', severity: 'HIGH',
    findingStatus: 'OPEN', closedReason: null, outcome: 'OPEN', suppressedUntil: null, dueAt: null, assetId: null, assetName: null,
    addedAt: '2026-11-01T00:00:00Z', addedBy: 'system', addSource: 'CREATE',
    ownerAtAdd: { teamId: 'team-1', teamName: 'Payments', status: 'OWNED', assignmentId: 'a-1' },
    currentOwnership: {
      objectId: 'f-1', authorityDomain: 'CORE', authorityState: 'CANONICAL', ownerTeamId: 'team-2', ownerTeamName: 'Identity',
      ownershipStatus: 'OWNED', sourceKind: 'MANUAL', resolvedAt: null, legacyOwnerLabel: null,
    },
    ownershipChanged: false, ownerAssignedSinceLaunch: false, campaignExceptionStatus: null,
    ...overrides,
  };
}

afterEach(() => vi.restoreAllMocks());

describe('CampaignExceptionForm', () => {
  it('requests an exception for a chosen member finding and labels it campaign-only', async () => {
    vi.spyOn(api, 'listCampaignMembers').mockResolvedValue({ items: [member()], nextCursor: null });
    const add = vi.spyOn(api, 'addCampaignException').mockResolvedValue({ id: 'e1' } as never);
    const onCreated = vi.fn();
    renderWithProviders(<CampaignExceptionForm campaignId="c1" onCreated={onCreated} />);
    expect(screen.getByText(/Campaign-only exception, does not change the finding/)).toBeInTheDocument();
    const submit = screen.getByRole('button', { name: 'Request exception' });
    expect(submit).toBeDisabled();
    await screen.findByRole('option', { name: /F-100/ });
    expect(screen.queryByText(/Showing the first/)).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Member finding'), { target: { value: 'f-1' } });
    fireEvent.change(screen.getByLabelText('Title'), { target: { value: 'Vendor patch pending' } });
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Waiting on vendor' } });
    fireEvent.change(screen.getByLabelText('Decision due (optional)'), { target: { value: '2026-12-01' } });
    fireEvent.change(screen.getByLabelText('Expires (optional)'), { target: { value: '2999-01-31' } });
    fireEvent.click(submit);
    await waitFor(() => expect(add).toHaveBeenCalledWith('c1', expect.objectContaining({
      findingId: 'f-1', title: 'Vendor patch pending', reason: 'Waiting on vendor', expiresAt: expect.stringMatching(/^2999-01-3/),
    })));
    await waitFor(() => expect(onCreated).toHaveBeenCalled());
    expect(screen.getByLabelText('Title')).toHaveValue('');
  });

  it('memberPickerLoadsBeyond200: pages 250 members through Load more with the server cursor', async () => {
    const all = Array.from({ length: 250 }, (_, i) => member({ findingId: `f-${i}`, displayId: `F-${1000 + i}`, title: `Finding ${i}` }));
    const list = vi.spyOn(api, 'listCampaignMembers').mockImplementation(async (_id, params) => (
      params?.cursor === 'page-2'
        ? { items: all.slice(200), nextCursor: null }
        : { items: all.slice(0, 200), nextCursor: 'page-2' }
    ));
    renderWithProviders(<CampaignExceptionForm campaignId="c1" onCreated={vi.fn()} />);
    await screen.findByRole('option', { name: /F-1199/ });
    expect(screen.queryByRole('option', { name: /F-1249/ })).not.toBeInTheDocument();
    expect(screen.queryByText(/Showing the first/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }));
    await screen.findByRole('option', { name: /F-1249/ });
    expect(list).toHaveBeenLastCalledWith('c1', expect.objectContaining({ cursor: 'page-2' }));
    expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
    expect(screen.getAllByRole('option')).toHaveLength(251);
  });

  it('searches on the server with q and keeps the chosen member selectable', async () => {
    const list = vi.spyOn(api, 'listCampaignMembers').mockImplementation(async (_id, params) => (
      params?.q === 'zebra'
        ? { items: [member({ findingId: 'f-z', displayId: 'F-777', title: 'Zebra' })], nextCursor: null }
        : { items: [member()], nextCursor: null }
    ));
    renderWithProviders(<CampaignExceptionForm campaignId="c1" onCreated={vi.fn()} />);
    await screen.findByRole('option', { name: /F-100/ });
    fireEvent.change(screen.getByLabelText('Member finding'), { target: { value: 'f-1' } });
    fireEvent.change(screen.getByLabelText('Search members'), { target: { value: 'zebra' } });
    await screen.findByRole('option', { name: /F-777/ });
    expect(list).toHaveBeenCalledWith('c1', expect.objectContaining({ q: 'zebra' }));
    expect(screen.getByLabelText('Member finding')).toHaveValue('f-1');
  });

  it('shows a refused exception without clearing the draft', async () => {
    vi.spyOn(api, 'listCampaignMembers').mockResolvedValue({ items: [member()], nextCursor: null });
    vi.spyOn(api, 'addCampaignException').mockRejectedValue(new Error('Finding is not a member of this campaign'));
    renderWithProviders(<CampaignExceptionForm campaignId="c1" onCreated={vi.fn()} />);
    await screen.findByRole('option', { name: /F-100/ });
    fireEvent.change(screen.getByLabelText('Member finding'), { target: { value: 'f-1' } });
    fireEvent.change(screen.getByLabelText('Title'), { target: { value: 'T' } });
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'R' } });
    fireEvent.click(screen.getByRole('button', { name: 'Request exception' }));
    expect(await screen.findByText('Finding is not a member of this campaign')).toBeInTheDocument();
    expect(screen.getByLabelText('Title')).toHaveValue('T');
  });

  it('reports members that could not be loaded', async () => {
    vi.spyOn(api, 'listCampaignMembers').mockRejectedValue(new Error('x'));
    renderWithProviders(<CampaignExceptionForm campaignId="c1" onCreated={vi.fn()} />);
    expect(await screen.findByText('Campaign members could not be loaded.')).toBeInTheDocument();
  });
});
