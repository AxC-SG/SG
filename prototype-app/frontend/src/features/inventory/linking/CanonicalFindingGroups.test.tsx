import React from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../../../test/test-utils';
import { FindingsPage } from '../../../pages/FindingsPage';
import { canonicalAssetsApi } from './api';
import { CampaignRealHostsTile } from './CampaignRealHostsTile';
import { CanonicalFindingGroups } from './CanonicalFindingGroups';
import type { CanonicalReaders, FindingGroupPage } from './types';

const READERS: CanonicalReaders = {
  INVENTORY_HOSTS: false, ASSET_COUNTS: false, FINDINGS_GROUPING: true, SLA: true, OWNERSHIP: true, TICKETS: false, CAMPAIGNS: true
};

const page: FindingGroupPage = {
  items: [{
    canonicalAssetId: 'canonical-1', assetName: 'walrus-server', vulnerabilityId: 'v-1', externalId: 'CVE-2026-1234',
    severity: 'HIGH', status: 'OPEN', sourceFindingCount: 2, sourceAssetCount: 2, findingIds: ['f-1', 'f-2'],
    displayIds: ['F-001', 'F-002'], maxRiskScore: 8.1, firstSeenAt: '2026-11-01T00:00:00Z', dueAt: '2026-11-15T00:00:00Z',
    latestDueAt: '2026-12-30T00:00:00Z', slaBreached: true, tickets: ['servicenow:INC0012'],
    owner: { status: 'OWNED', teamId: 't-1', teamName: 'Platform', sourceKind: 'SERVICENOW', fromAssetId: 'a-1', conflictingTeamIds: [] }
  }],
  page: 0, size: 50, total: 1, sourceFindings: 2, slaCanonical: true, ownershipCanonical: true
};

describe('Canonical readers in findings and campaigns', () => {
  afterEach(() => vi.restoreAllMocks());

  it('groups findings by host with one SLA clock, owner and ticket', async () => {
    const groups = vi.spyOn(canonicalAssetsApi, 'findingGroups').mockResolvedValue(page);
    renderWithProviders(<CanonicalFindingGroups />);

    expect(await screen.findByText('walrus-server')).toBeInTheDocument();
    expect(screen.getByText(/1 host and vulnerability groups from 2 open source findings/)).toBeInTheDocument();
    expect(screen.getByText(/One SLA clock per group/)).toBeInTheDocument();
    expect(screen.getByText('Breached', { exact: false })).toBeInTheDocument();
    expect(screen.getByText('Platform')).toBeInTheDocument();
    expect(screen.getByText('INC0012')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'F-002' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Severity'), { target: { value: 'CRITICAL' } });
    await waitFor(() => expect(groups).toHaveBeenLastCalledWith(expect.objectContaining({ severity: 'CRITICAL', page: 0 })));
  });

  it('opens the findings page grouped when the reader is on', async () => {
    vi.spyOn(canonicalAssetsApi, 'readers').mockResolvedValue(READERS);
    vi.spyOn(canonicalAssetsApi, 'findingGroups').mockResolvedValue(page);
    renderWithProviders(<FindingsPage />);
    expect(await screen.findByRole('button', { name: 'By host' })).toHaveAttribute('aria-pressed', 'true');
    expect(await screen.findByText('walrus-server')).toBeInTheDocument();
  });

  it('shows real-host counts on a campaign when the reader is on', async () => {
    vi.spyOn(canonicalAssetsApi, 'readers').mockResolvedValue(READERS);
    vi.spyOn(canonicalAssetsApi, 'campaignCounts').mockResolvedValue({
      campaignId: 'c-1', sourceFindings: 9, openSourceFindings: 6, sourceAssets: 6, canonicalAssets: 2, openCanonicalGroups: 3
    });
    renderWithProviders(<CampaignRealHostsTile campaignId="c-1" />);
    expect(await screen.findByText('Real Hosts')).toBeInTheDocument();
    expect(screen.getByText(/6 source records · 3 open host\/vulnerability groups/)).toBeInTheDocument();
  });

  it('renders nothing on a campaign while the reader is off', async () => {
    vi.spyOn(canonicalAssetsApi, 'readers').mockResolvedValue({ ...READERS, CAMPAIGNS: false });
    const counts = vi.spyOn(canonicalAssetsApi, 'campaignCounts');
    const { container } = renderWithProviders(<CampaignRealHostsTile campaignId="c-1" />);
    await waitFor(() => expect(canonicalAssetsApi.readers).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
    expect(counts).not.toHaveBeenCalled();
  });
});
