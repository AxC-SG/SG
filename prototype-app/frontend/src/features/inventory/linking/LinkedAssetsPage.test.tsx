import React from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../../../test/test-utils';
import * as authContext from '../../auth/context';
import type { ActorContext } from '../../auth/types';
import { canonicalAssetsApi } from './api';
import { reviewReason } from './format';
import { LinkedAssetsPage } from './LinkedAssetsPage';
import type { CanonicalAssetSummary, ReviewItem } from './types';

function asRoles(roles: string[]) {
  vi.spyOn(authContext, 'useActor').mockReturnValue({ roles } as unknown as ActorContext);
}

const walrus: CanonicalAssetSummary = {
  id: 'canonical-1', assetType: 'HOST', displayName: 'walrus-server', status: 'ACTIVE', memberCount: 3,
  sources: ['aws', 'sccm', 'servicenow'], inCmdb: true, inCloud: true, inPatchTool: false, gaps: ['MISSING_PATCH_TOOL'],
  createdAt: null, updatedAt: null, primaryAssetId: 'asset-ec2'
};

const suggestion: ReviewItem = {
  id: 'review-1', kind: 'SUGGESTION', status: 'OPEN', assetIds: ['a-1', 'a-2'],
  evidence: { reason: 'WEAK_KEY_MATCH', rule: 'H7', matchedValues: { shortHostname: 'db-07', privateIp: '10.1.2.3' } },
  resolution: null, resolvedBy: null, resolvedAt: null, createdAt: null, lastSeenAt: null,
  assets: ['a-1', 'a-2'].map((id, index) => ({
    assetId: id, name: index ? 'db-07 (BigFix)' : 'db-07 (ServiceNow)', identifier: id, assetType: 'HOST',
    sourceSystem: index ? 'patch-bigfix' : 'servicenow', cloudInstanceId: null, cmdbObjectId: null, serialNumber: null,
    biosUuid: null, fqdn: null, shortHostname: 'db-07', macAddresses: [], privateIps: ['10.1.2.3'], canonicalAssetId: `c-${id}`
  }))
};

describe('LinkedAssetsPage', () => {
  afterEach(() => vi.restoreAllMocks());

  it('lists real hosts with their sources and gaps; readers see no admin tabs', async () => {
    asRoles(['SECURITY_ANALYST']);
    const list = vi.spyOn(canonicalAssetsApi, 'list').mockResolvedValue({ items: [walrus], page: 0, size: 50, total: 1 });
    renderWithProviders(<LinkedAssetsPage />, { initialEntries: ['/inventory/linked-assets'] });

    const link = await screen.findByRole('link', { name: 'walrus-server' });
    expect(link).toHaveAttribute('href', expect.stringContaining('asset-ec2'));
    expect(screen.getByText('servicenow')).toBeInTheDocument();
    expect(screen.getByText('No patch tool')).toBeInTheDocument();
    expect(list).toHaveBeenCalledWith(expect.objectContaining({ type: 'HOST', minMembers: 2 }));
    expect(screen.queryByRole('button', { name: 'Review queue' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Settings' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Images' }));
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ type: 'CONTAINER_IMAGE' })));
  });

  it('shows coverage totals and the hosts with gaps', async () => {
    asRoles(['SECURITY_ANALYST']);
    vi.spyOn(canonicalAssetsApi, 'coverageGaps').mockResolvedValue({
      canonicalAssets: 40, missingCmdb: 7, missingPatchTool: 12, assets: { items: [], page: 0, size: 1, total: 0 }
    });
    const list = vi.spyOn(canonicalAssetsApi, 'list').mockResolvedValue({ items: [walrus], page: 0, size: 50, total: 1 });
    renderWithProviders(<LinkedAssetsPage />, { initialEntries: ['/inventory/linked-assets?tab=coverage'] });

    const totals = await screen.findByLabelText('Coverage totals');
    expect(within(totals).getByText('12')).toBeInTheDocument();
    expect(list).toHaveBeenCalledWith(expect.objectContaining({ hasGap: true, type: 'HOST' }));
  });

  it('lets an admin link a suggested pair after a preview', async () => {
    asRoles(['INVENTORY_ADMIN']);
    vi.spyOn(canonicalAssetsApi, 'reviewItems').mockResolvedValue({ items: [suggestion], page: 0, size: 25, total: 1 });
    const preview = vi.spyOn(canonicalAssetsApi, 'previewResolve').mockResolvedValue({
      action: 'RESOLVE', canonicalAssetId: null, assetId: null, affectedCanonicalAssetIds: ['c-a-1', 'c-a-2'],
      membersBefore: 2, membersAfter: 2, previewToken: 'token-1'
    });
    const resolve = vi.spyOn(canonicalAssetsApi, 'resolve').mockResolvedValue({});
    renderWithProviders(<LinkedAssetsPage />, { initialEntries: ['/inventory/linked-assets?tab=review'] });

    expect(await screen.findByText('Same hostname and private IP: db-07 + 10.1.2.3')).toBeInTheDocument();
    expect(screen.getByRole('columnheader', { name: 'db-07 (BigFix)' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Link these assets' }));
    await waitFor(() => expect(preview).toHaveBeenCalledWith('review-1', 'LINK'));
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm link' }));
    await waitFor(() => expect(resolve).toHaveBeenCalledWith('review-1', 'LINK', 'token-1'));
  });

  it('explains every review reason', () => {
    expect(reviewReason({ reason: 'CONFLICTING_VALUES', property: 'serialNumber', values: ['a', 'b'] }))
      .toBe('Different serialNumber values: a, b');
    expect(reviewReason({ reason: 'KEY_SHARED_BY_TOO_MANY_ASSETS', value: '0', assetCount: 80 })).toBe('0 is reported by 80 assets');
    expect(reviewReason({ reason: 'TWO_MEMBERS_FROM_ONE_SOURCE', source: 'sccm' })).toBe('Two records from sccm');
    expect(reviewReason({ reason: 'BLOCKED_PAIR' })).toBe('An administrator kept two of these apart');
    expect(reviewReason({ reason: 'GROUP_TOO_LARGE', size: 25, limit: 20 })).toBe('25 assets would form one group (limit 20)');
    expect(reviewReason({})).toBe('Needs review');
  });
});
