import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import { canonicalAssetsApi } from '../features/inventory/linking/api';
import { renderWithProviders } from '../test/test-utils';
import { HostAssetDetailPage } from './HostAssetDetailPage';

const EMPTY_BOM_EVIDENCE = {
  documentCount: 0,
  componentCount: 0,
  evidenceCount: 0,
  vulnerabilityLinkCount: 0,
  componentsInWorkflow: 0,
  documents: [],
  components: [],
};

function buildHostDetail(overrides = {}) {
  return {
    host: {
      assetId: 'asset-1',
      ciId: 'ci-1',
      name: 'web-prod-01',
      identifier: 'web-prod-01.example.com',
      sysId: 'sys-1',
      aliasCount: 0,
      installedSoftwareCount: 3,
      openFindingCount: 1,
      totalFindingCount: 1,
      unresolvedReviewCount: 0,
      ...overrides,
    },
    aliases: [],
    software: [],
    findings: [],
    applicableCves: [],
    bomEvidence: EMPTY_BOM_EVIDENCE,
  };
}

describe('HostAssetDetailPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('shows loading state while host detail is fetching', () => {
    vi.spyOn(api, 'getHostAssetDetail').mockReturnValue(new Promise(() => {}));
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    expect(screen.getByText('Loading host detail...')).toBeInTheDocument();
  });

  it('renders host name after detail loads', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue(buildHostDetail());
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    await waitFor(() =>
      expect(screen.getByText('web-prod-01')).toBeInTheDocument()
    );
    expect(screen.getByText(/Last updated/i)).toBeInTheDocument();
  });

  it('hostDetailShowsExceptionCounts', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue(buildHostDetail({
      openFindingCount: 4, suppressedFindingCount: 2, falsePositiveFindingCount: 3, acceptedRiskFindingCount: 1,
    }));
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);

    const counts = await screen.findByLabelText('Finding exception counts');
    const value = (label: string) => within(counts).getByText(label).nextSibling;
    expect(value('Open')).toHaveTextContent('4');
    expect(value('Suppressed')).toHaveTextContent('2');
    expect(value('False positive')).toHaveTextContent('3');
    expect(value('Accepted risk')).toHaveTextContent('1');
  });

  it('renders host identifier below host name', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue(buildHostDetail());
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    await waitFor(() =>
      expect(screen.getByText('web-prod-01.example.com')).toBeInTheDocument()
    );
  });

  it('shows error notice when host detail fetch fails', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockRejectedValue(new Error('Asset not found'));
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    await waitFor(() =>
      expect(screen.getByText('Asset not found')).toBeInTheDocument()
    );
  });

  it('offers retry on a failed host lookup without also claiming the detail is absent', async () => {
    const load = vi.spyOn(api, 'getHostAssetDetail').mockRejectedValueOnce(new Error('Gateway timeout')).mockResolvedValue(buildHostDetail());
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);

    expect(await screen.findByRole('alert')).toHaveTextContent('Gateway timeout');
    expect(screen.queryByText('No host detail is available for the selected asset.')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('web-prod-01')).toBeInTheDocument();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it('shows the Linked sources panel for the host', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue(buildHostDetail());
    const byAsset = vi.spyOn(canonicalAssetsApi, 'byAsset').mockReturnValue(new Promise(() => {}));
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);

    const panel = await screen.findByRole('region', { name: 'Linked sources' });
    expect(within(panel).getByRole('heading', { name: 'Linked sources' })).toBeInTheDocument();
    expect(byAsset).toHaveBeenCalledWith('asset-1');
  });

  it('renders the Ownership section label after data loads', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue(buildHostDetail());
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    await waitFor(() =>
      expect(screen.getByText('Ownership')).toBeInTheDocument()
    );
  });

  it('shows resolved ownership separately from raw evidence once inventory ownership is canonical', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue({
      ...buildHostDetail({ ownerEmail: 'legacy-owner@example.test', supportGroup: 'SN-NET-OPS' }),
      ownership: {
        objectId: 'asset-1',
        ownerTeamId: 'team-1',
        ownerTeamName: 'Payments',
        ownershipStatus: 'OWNED',
        sourceKind: 'SERVICENOW',
        inheritanceDepth: 1,
      },
    });
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    expect(await screen.findByText('Resolved ownership')).toBeInTheDocument();
    expect(screen.getByText('Payments')).toBeInTheDocument();
    expect(screen.getByText('Inherited (1 level up)')).toBeInTheDocument();
    // Raw CMDB values remain visible, but under the evidence heading rather than as the owner.
    expect(screen.getByText('Observed ownership evidence')).toBeInTheDocument();
    expect(screen.getByText('legacy-owner@example.test')).toBeInTheDocument();
    expect(screen.queryByText('Ownership')).not.toBeInTheDocument();
  });

  it('hostDetailShowsSupportGroupOnlyAsEvidence', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue({
      ...buildHostDetail({ ownerEmail: 'legacy-owner@example.test', supportGroup: 'SN-NET-OPS' }),
      findings: [{
        id: 'finding-1', displayId: 'F-1', vulnerabilityId: 'CVE-2022-1', packageName: 'chrome', packageVersion: '1', severity: 'HIGH',
        status: 'OPEN', decisionState: 'AFFECTED', riskScore: 5, confidenceScore: 0.9, assigneeName: 'ada',
        creationSource: 'AUTOMATIC', lastObservedAt: '2024-01-01T00:00:00Z',
      }],
      ownership: { objectId: 'asset-1', ownerTeamId: 'team-1', ownerTeamName: 'Payments',
        ownershipStatus: 'OWNED', sourceKind: 'SERVICENOW' },
    });
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    await screen.findByText('Resolved ownership');

    // The raw support group appears once, inside the evidence panel, which names its source.
    const evidence = screen.getByText('Observed ownership evidence').closest('.fd3-panel') as HTMLElement;
    expect(within(evidence).getByText('SN-NET-OPS')).toBeInTheDocument();
    expect(within(evidence).getByText(/CMDB/)).toBeInTheDocument();
    expect(screen.getAllByText('SN-NET-OPS')).toHaveLength(1);
    const resolved = screen.getByText('Resolved ownership').closest('.fd3-panel') as HTMLElement;
    expect(within(resolved).queryByText(/Support Group/i)).not.toBeInTheDocument();

    // A created finding's owner column is the host's resolved team, never the raw group.
    fireEvent.click(screen.getByRole('button', { name: /Created findings/ }));
    await screen.findByText('F-1');
    expect(screen.getAllByText('Payments').length).toBeGreaterThan(1);
    expect(screen.getAllByText('SN-NET-OPS')).toHaveLength(1);
  });

  it('does not show loading when no assetId is provided', () => {
    renderWithProviders(<HostAssetDetailPage />);
    expect(screen.queryByText('Loading host detail...')).not.toBeInTheDocument();
  });

  it('renders finding id, package, owner, and other detail columns on the Created findings tab', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue({
      ...buildHostDetail(),
      findings: [
        {
          id: 'finding-1',
          displayId: 'F-0C965093EDAE',
          vulnerabilityId: 'CVE-2022-32114',
          packageName: 'chrome',
          packageVersion: '90.0.4430.212',
          severity: 'CRITICAL',
          status: 'OPEN',
          decisionState: 'AFFECTED',
          riskScore: 8.2,
          confidenceScore: 0.9,
          creationSource: 'AUTOMATIC',
          lastObservedAt: '2024-01-01T00:00:00Z',
        },
      ],
    });
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    await waitFor(() => expect(screen.getByText('web-prod-01')).toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: /Created findings/ }));

    expect(await screen.findByText('F-0C965093EDAE')).toBeInTheDocument();
    expect(screen.getByText('CVE-2022-32114')).toBeInTheDocument();
    expect(screen.getByText('chrome')).toBeInTheDocument();
    expect(screen.getByText('90.0.4430.212')).toBeInTheDocument();
    // Without a resolved owner the Owner cell reads Unowned; it never falls back to the finding's assignee.
    expect(screen.getByText('Unowned')).toBeInTheDocument();
    expect(screen.getByText('No ownership source')).toBeInTheDocument();
    expect(screen.getByText('Automatic')).toBeInTheDocument();
  });

  it('filters the Installed software tab to only records needing review when the attention card is clicked', async () => {
    vi.spyOn(api, 'getHostAssetDetail').mockResolvedValue({
      ...buildHostDetail({ unresolvedReviewCount: 1 }),
      software: [
        {
          id: 'sw-clean',
          displayName: 'Clean Package',
          activeInstall: true,
          unlicensedInstall: false,
          needsVersionReview: false,
          needsIdentityReview: false,
          needsDiscoveryModelReview: false,
          sourceSystem: 'sbom',
        },
        {
          id: 'sw-needs-review',
          displayName: 'Needs Review Package',
          activeInstall: true,
          unlicensedInstall: false,
          needsVersionReview: true,
          needsIdentityReview: false,
          needsDiscoveryModelReview: false,
          sourceSystem: 'sbom',
        },
      ],
    });
    renderWithProviders(<HostAssetDetailPage assetId="asset-1" />);
    await waitFor(() => expect(screen.getByText('web-prod-01')).toBeInTheDocument());

    expect(screen.getByText('Clean Package')).toBeInTheDocument();
    expect(screen.getByText('Needs Review Package')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Inventory records need review/ }));

    expect(screen.getByText('Showing software needing review only (1 item)')).toBeInTheDocument();
    expect(screen.getByText('Needs Review Package')).toBeInTheDocument();
    expect(screen.queryByText('Clean Package')).not.toBeInTheDocument();
  });
});
