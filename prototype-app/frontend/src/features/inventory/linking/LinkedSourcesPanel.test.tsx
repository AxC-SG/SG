import React from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../../api/client';
import { renderWithProviders } from '../../../test/test-utils';
import * as authContext from '../../auth/context';
import type { ActorContext } from '../../auth/types';
import { canonicalAssetsApi } from './api';
import { linkReasons } from './format';
import { LinkedSourcesPanel } from './LinkedSourcesPanel';
import type { CanonicalAssetDetail } from './types';

function detail(overrides: Partial<CanonicalAssetDetail> = {}): CanonicalAssetDetail {
  return {
    summary: {
      id: 'canonical-1', assetType: 'HOST', displayName: 'walrus-server', status: 'ACTIVE', memberCount: 2,
      sources: ['aws', 'servicenow'], inCmdb: true, inCloud: true, inPatchTool: false, gaps: ['MISSING_PATCH_TOOL'],
      createdAt: null, updatedAt: null, primaryAssetId: 'asset-ec2'
    },
    mergedIntoId: null,
    attributes: { state: 'ACTIVE', environment: 'prod', businessCriticality: 'HIGH', cloudProvider: 'aws' },
    members: [
      {
        assetId: 'asset-ec2', name: 'walrus-server', identifier: 'arn:aws:ec2:us-east-1:1:instance/i-0abc', state: 'ACTIVE',
        sourceSystem: 'aws', cloudProvider: 'aws', cloudInstanceId: 'i-0abc', serialNumber: null, fqdn: null,
        shortHostname: 'walrus-server', environment: null, businessCriticality: null, linkedBy: 'RULE', linkedAt: null
      },
      {
        assetId: 'asset-sn', name: 'walrus-server.corp', identifier: 'ci:5f1e', state: 'ACTIVE', sourceSystem: 'servicenow',
        cloudProvider: null, cloudInstanceId: null, serialNumber: null, fqdn: 'walrus-server.corp', shortHostname: 'walrus-server',
        environment: 'prod', businessCriticality: 'HIGH', linkedBy: 'RULE', linkedAt: null
      }
    ],
    edges: [{
      leftAssetId: 'asset-ec2', rightAssetId: 'asset-sn', rule: 'H2', matchedValues: { cmdbObjectId: 'i-0abc' },
      pinned: false, actor: null, createdAt: null
    }],
    ...overrides
  };
}

function asRoles(roles: string[]) {
  vi.spyOn(authContext, 'useActor').mockReturnValue({ roles } as unknown as ActorContext);
}

describe('LinkedSourcesPanel', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('lists the linked sources and why they are linked', async () => {
    asRoles(['SECURITY_ANALYST']);
    vi.spyOn(canonicalAssetsApi, 'byAsset').mockResolvedValue(detail());
    renderWithProviders(<LinkedSourcesPanel assetId="asset-ec2" />);

    expect(await screen.findByText(/reported by 2 sources: aws, servicenow/)).toBeInTheDocument();
    expect(screen.getAllByText('CMDB object ID matches the cloud instance ID (i-0abc)')).toHaveLength(2);
    expect(screen.getByText('(this record)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Unlink/ })).not.toBeInTheDocument();
  });

  it('says when the host is not evaluated yet', async () => {
    asRoles(['SECURITY_ANALYST']);
    vi.spyOn(canonicalAssetsApi, 'byAsset').mockRejectedValue(new ApiError('Not linked', 404));
    renderWithProviders(<LinkedSourcesPanel assetId="asset-new" />);
    expect(await screen.findByText(/not been evaluated for linking yet/)).toBeInTheDocument();
  });

  it('says when no other tool reports the host', async () => {
    asRoles(['SECURITY_ANALYST']);
    vi.spyOn(canonicalAssetsApi, 'byAsset').mockResolvedValue(detail({ members: detail().members.slice(0, 1), edges: [] }));
    renderWithProviders(<LinkedSourcesPanel assetId="asset-ec2" />);
    expect(await screen.findByText(/No other tool reports this host/)).toBeInTheDocument();
  });

  it('lets an inventory admin unlink a source after a preview', async () => {
    asRoles(['INVENTORY_ADMIN']);
    vi.spyOn(canonicalAssetsApi, 'byAsset').mockResolvedValue(detail());
    const preview = vi.spyOn(canonicalAssetsApi, 'previewUnlink').mockResolvedValue({
      action: 'UNLINK', canonicalAssetId: 'canonical-1', assetId: 'asset-sn', affectedCanonicalAssetIds: ['canonical-1'],
      membersBefore: 2, membersAfter: 1, previewToken: 'token-1'
    });
    const unlink = vi.spyOn(canonicalAssetsApi, 'unlink').mockResolvedValue(detail());
    renderWithProviders(<LinkedSourcesPanel assetId="asset-ec2" />);

    fireEvent.click(await screen.findByRole('button', { name: 'Unlink walrus-server.corp' }));
    await waitFor(() => expect(preview).toHaveBeenCalledWith('canonical-1', 'asset-sn'));
    expect(await screen.findByText(/1 source stay linked/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Confirm unlink' }));
    await waitFor(() => expect(unlink).toHaveBeenCalledWith('canonical-1', 'asset-sn', 'token-1', 'Unlinked from host detail'));
  });

  it('shows the server message when the preview is refused', async () => {
    asRoles(['TENANT_ADMIN']);
    vi.spyOn(canonicalAssetsApi, 'byAsset').mockResolvedValue(detail());
    vi.spyOn(canonicalAssetsApi, 'previewUnlink').mockRejectedValue(new Error('The linked assets changed since the preview; preview again.'));
    renderWithProviders(<LinkedSourcesPanel assetId="asset-ec2" />);
    fireEvent.click(await screen.findByRole('button', { name: 'Unlink walrus-server.corp' }));
    expect(await screen.findByText(/preview again/)).toBeInTheDocument();
  });

  it('can retry after a service failure', async () => {
    asRoles(['SECURITY_ANALYST']);
    vi.spyOn(canonicalAssetsApi, 'byAsset').mockRejectedValueOnce(new Error('Unavailable')).mockResolvedValue(detail());
    renderWithProviders(<LinkedSourcesPanel assetId="asset-ec2" />);
    expect(await screen.findByText(/unavailable right now/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry linked sources' }));
    expect(await screen.findByText(/reported by 2 sources/)).toBeInTheDocument();
  });
});

describe('linkReasons', () => {
  it('falls back to the manual reason for a pinned member without rule edges', () => {
    const member = { ...detail().members[0], linkedBy: 'MANUAL' as const };
    expect(linkReasons(member, [])).toEqual(['Linked by an administrator']);
  });
});
