import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Route, Routes } from 'react-router-dom';
import { api } from '../api/client';
import { cveWorkbenchApi } from '../features/cve-workbench/api';
import type { CveDetail } from '../features/cve-workbench/types';
import { renderWithProviders } from '../test/test-utils';
import { VulnRepoCveAssetsPage } from './VulnRepoCveAssetsPage';

const CVE_ID = 'CVE-2024-1234';
const PAGE_PATH = `/vuln-repo/org-cves/${CVE_ID}/assets`;
const EMPTY_FINDINGS_PAGE = { items: [], page: 0, size: 1000, totalItems: 0, totalPages: 0 };

function buildCveDetail(overrides: Partial<CveDetail> = {}): CveDetail {
  return {
    summary: {
      externalId: CVE_ID,
      title: 'Test CVE',
      description: 'A test vulnerability',
      severity: 'HIGH',
    },
    signals: {
      exploitAvailable: false,
      exploitReason: '',
      systemsImpacted: false,
      componentCount: 0,
      softwareCount: 0,
      assetCount: 0,
      patchAvailable: false,
    },
    investigations: [],
    assessments: [],
    matchedSoftware: [],
    vendorIntelligence: [],
    ...overrides,
  };
}

function renderPage() {
  return renderWithProviders(
    <Routes>
      <Route path="/vuln-repo/org-cves/:cveId/assets" element={<VulnRepoCveAssetsPage />} />
    </Routes>,
    { initialEntries: [PAGE_PATH] }
  );
}

async function openFindingConfig() {
  vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue(buildCveDetail({
    matchedSoftware: [{ componentId: 'cmp-1', assetId: 'asset-1', assetName: 'web-prod-01', assetIdentifier: 'web-prod-01.example.com',
      assetType: 'HOST', ecosystem: 'npm', packageName: 'lodash', version: '4.17.15', applicabilityState: 'APPLICABLE',
      computedImpactState: 'IMPACTED', impactState: 'IMPACTED', eligibleForFinding: true, supportGroup: 'Platform Team' }],
  }));
  vi.spyOn(api, 'listFindings').mockResolvedValue(EMPTY_FINDINGS_PAGE);
  renderPage();
  await screen.findByText('web-prod-01');
  fireEvent.click(screen.getAllByRole('checkbox')[0]);
  fireEvent.click(screen.getByRole('button', { name: /^Create Findings$/ }));
}

describe('VulnRepoCveAssetsPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('cveAssetsOwnerTeamFilterWhenCanonical', async () => {
    const canonical = (team: string, name: string) => ({ displayName: name, authorityState: 'CANONICAL', ownershipStatus: 'OWNED', ownerTeam: name,
      ownerTeamId: team, supportGroup: 'SN-NET-OPS' });
    const sw = (id: string, asset: string) => ({ componentId: `cmp-${id}`, assetId: `asset-${id}`, assetName: asset, assetIdentifier: `${asset}.example.com`,
      assetType: 'HOST', ecosystem: 'npm', packageName: 'lodash', version: '4.17.15', applicabilityState: 'APPLICABLE', computedImpactState: 'IMPACTED',
      impactState: 'IMPACTED', eligibleForFinding: true, supportGroup: 'SN-NET-OPS' });
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue(buildCveDetail({ matchedSoftware: [sw('1', 'web-prod-01'), sw('2', 'web-prod-02')] as never }));
    const finding = (id: string, asset: string, ownership: unknown) => ({ id: `f-${id}`, displayId: `F-${id}`, assetIdentifier: `${asset}.example.com`, vulnerabilityId: CVE_ID,
      severity: 'HIGH', status: 'OPEN', evidence: '{}', ownership });
    vi.spyOn(api, 'listFindings').mockResolvedValue({ ...EMPTY_FINDINGS_PAGE, totalItems: 2, items: [
      finding('1', 'web-prod-01', canonical('team-1', 'Payments')), finding('2', 'web-prod-02', canonical('team-2', 'Platform')),
    ] } as never);
    vi.spyOn(api, 'getOwnershipCoverage').mockResolvedValue({ authorityState: 'CANONICAL', owned: 2, unowned: 0, conflict: 0, unlinked: 0, refreshing: 0 });
    vi.spyOn(api, 'listOwnershipTeams').mockResolvedValue([
      { id: 'team-1', name: 'Payments', parentTeamId: null, ticketAssignmentGroup: null, status: 'ACTIVE', version: 1 },
      { id: 'team-2', name: 'Platform', parentTeamId: null, ticketAssignmentGroup: null, status: 'ACTIVE', version: 1 },
    ] as never);
    renderPage();
    await screen.findByText('web-prod-01');

    // The raw support group is evidence, not a filter; the owner team filter narrows by stable team ID.
    expect(screen.queryByPlaceholderText('Filter group...')).not.toBeInTheDocument();
    expect(screen.getByText('SUPPORT GROUP (EVIDENCE · CMDB)')).toBeInTheDocument();
    await screen.findByRole('option', { name: 'Platform' });
    fireEvent.change(screen.getByLabelText('Filter owner team'), { target: { value: 'team-2' } });
    await waitFor(() => expect(screen.queryByText('web-prod-01')).not.toBeInTheDocument());
    expect(screen.getByText('web-prod-02')).toBeInTheDocument();
  });

  it('keeps the support group filter while inventory ownership is legacy', async () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue(buildCveDetail({ matchedSoftware: [{ componentId: 'cmp-1', assetId: 'asset-1', assetName: 'web-prod-01',
      assetIdentifier: 'web-prod-01.example.com', assetType: 'HOST', ecosystem: 'npm', packageName: 'lodash', version: '4.17.15', applicabilityState: 'APPLICABLE',
      computedImpactState: 'IMPACTED', impactState: 'IMPACTED', eligibleForFinding: true, supportGroup: 'Platform Team' }] as never }));
    vi.spyOn(api, 'listFindings').mockResolvedValue(EMPTY_FINDINGS_PAGE);
    vi.spyOn(api, 'getOwnershipCoverage').mockResolvedValue({ authorityState: 'LEGACY_PENDING_MIGRATION', owned: 0, unowned: 0, conflict: 0, unlinked: 0, refreshing: 0 });
    renderPage();
    await screen.findByText('web-prod-01');
    expect(await screen.findByPlaceholderText('Filter group...')).toBeInTheDocument();
    expect(screen.queryByLabelText('Filter owner team')).not.toBeInTheDocument();
  });

  it('creates findings with the chosen severity, due date and metadata', async () => {
    const create = vi.spyOn(cveWorkbenchApi, 'createManualFindings').mockResolvedValue({ cveId: CVE_ID, eligibleComponentCount: 1, createdCount: 1, reopenedCount: 0, alreadyOpenCount: 0, message: 'Created' });
    const ticket = vi.spyOn(cveWorkbenchApi, 'createServiceNowIncident');
    await openFindingConfig();
    fireEvent.change(screen.getByLabelText('Finding severity'), { target: { value: 'Critical' } });
    fireEvent.change(screen.getByLabelText('Finding due date'), { target: { value: '2026-11-01' } });
    fireEvent.change(screen.getByLabelText('Finding tags'), { target: { value: 'patch-now' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create Findings (1)' }));
    expect(await screen.findByText('Created 1 finding(s).')).toBeVisible();
    expect(create).toHaveBeenCalledWith(CVE_ID, expect.objectContaining({ componentIds: ['cmp-1'], severity: 'CRITICAL', dueDate: '2026-11-01', justification: expect.stringContaining('Tags: patch-now') }));
    expect(ticket).not.toHaveBeenCalled();
  });

  it('hidesSupportGroupOptionWhenRoutingIsCanonical', async () => {
    vi.spyOn(api, 'previewTickets').mockResolvedValue({ canonical: true, batches: [], unroutable: [], excluded: [], tenantDefaultGroup: null, routingHash: 'h', expiresAt: null });
    await openFindingConfig();
    await waitFor(() => expect(screen.queryByRole('option', { name: 'Assign by support group' })).not.toBeInTheDocument());
    expect(screen.getByRole('option', { name: 'Assign by asset owner' })).toBeInTheDocument();
  });

  it('keepsSupportGroupOptionForLegacyRouting', async () => {
    const previewSpy = vi.spyOn(api, 'previewTickets').mockResolvedValue({ canonical: false, batches: [], unroutable: [], excluded: [], tenantDefaultGroup: null, routingHash: null, expiresAt: null });
    await openFindingConfig();
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith({ cveId: CVE_ID, componentIds: ['cmp-1'] }));
    expect(screen.getByRole('option', { name: 'Assign by support group' })).toBeInTheDocument();
  });

  it('cveAssetsTicketUsesRoutingDialog', async () => {
    vi.spyOn(cveWorkbenchApi, 'createManualFindings').mockResolvedValue({ cveId: CVE_ID, eligibleComponentCount: 1, createdCount: 1, reopenedCount: 0, alreadyOpenCount: 0, message: 'Created' });
    const legacy = vi.spyOn(cveWorkbenchApi, 'createServiceNowIncident');
    const previewSpy = vi.spyOn(api, 'previewTickets').mockResolvedValue({
      canonical: true,
      batches: [{ bucket: 'TEAM', teamId: 'team-1', teamName: 'Payments', assignmentGroup: 'SN-PAY', routingSource: 'TEAM_MAPPING', findingIds: ['f1'] }],
      unroutable: [], excluded: [], tenantDefaultGroup: null, routingHash: 'hash-1', expiresAt: null,
    });
    const ticket = vi.spyOn(cveWorkbenchApi, 'createCveTickets').mockResolvedValue([{ provider: 'servicenow', providerName: 'ServiceNow', ticketKey: 'INC1', status: 'created' }]);
    await openFindingConfig();
    fireEvent.click(screen.getByLabelText('Create tickets in ServiceNow'));
    fireEvent.click(screen.getByRole('button', { name: 'Create Findings (1)' }));
    expect(await screen.findByText('Payments')).toBeInTheDocument();
    expect(previewSpy).toHaveBeenCalledWith(expect.objectContaining({ cveId: CVE_ID, componentIds: ['cmp-1'] }));
    fireEvent.click(screen.getByRole('button', { name: 'Create ticket' }));
    await waitFor(() => expect(ticket).toHaveBeenCalledWith(CVE_ID, expect.objectContaining({
      routingHash: 'hash-1', componentIds: ['cmp-1'], affectedAssets: [expect.objectContaining({ componentId: 'cmp-1' })],
    })));
    expect(await screen.findByText(/Created 1 finding\(s\).*1 ticket created/)).toBeVisible();
    expect(legacy).not.toHaveBeenCalled();
  });

  it('preserves a grouped creation error instead of silently creating a different finding type', async () => {
    const create = vi.spyOn(cveWorkbenchApi, 'createManualFindings').mockRejectedValue(new Error('Grouped finding unavailable'));
    await openFindingConfig();
    fireEvent.click(screen.getByRole('radio', { name: /CVE \+ Fix/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Create Findings (1)' }));
    expect(await screen.findByText('Failed to create findings: Grouped finding unavailable')).toBeVisible();
    expect(create).toHaveBeenCalledTimes(1);
    expect(create).toHaveBeenCalledWith(CVE_ID, expect.objectContaining({ findingCreationMode: 'CVE_FIX' }));
  });

  it('shows loading state while data is fetching', () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockReturnValue(new Promise(() => {}));
    vi.spyOn(api, 'listFindings').mockReturnValue(new Promise(() => {}));
    renderPage();
    expect(screen.getByText('Loading affected entities...')).toBeInTheDocument();
  });

  it('shows error message when the query fails', async () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockRejectedValue(new Error('Server error'));
    vi.spyOn(api, 'listFindings').mockResolvedValue(EMPTY_FINDINGS_PAGE);
    renderPage();
    await waitFor(() => expect(screen.getByText('Server error')).toBeInTheDocument());
  });

  it('shows empty state when no assets are matched', async () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue(buildCveDetail());
    vi.spyOn(api, 'listFindings').mockResolvedValue(EMPTY_FINDINGS_PAGE);
    renderPage();
    await waitFor(() =>
      expect(screen.getByText('No affected entities were found for this CVE.')).toBeInTheDocument()
    );
  });

  it('renders an asset row when matchedSoftware contains an entry with an assetId', async () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue(buildCveDetail({
      matchedSoftware: [
        {
          componentId: 'cmp-1',
          assetId: 'asset-1',
          assetName: 'web-prod-01',
          assetIdentifier: 'web-prod-01.example.com',
          assetType: 'HOST',
          ecosystem: 'npm',
          packageName: 'lodash',
          version: '4.17.15',
          applicabilityState: 'APPLICABLE',
          computedImpactState: 'IMPACTED',
          impactState: 'IMPACTED',
          eligibleForFinding: true,
        },
      ],
    }));
    vi.spyOn(api, 'listFindings').mockResolvedValue(EMPTY_FINDINGS_PAGE);
    renderPage();
    await waitFor(() => expect(screen.getByText('web-prod-01')).toBeInTheDocument());
  });

  it('disables Create Findings when no asset rows are selected', async () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue(buildCveDetail({
      matchedSoftware: [
        {
          componentId: 'cmp-1',
          assetId: 'asset-1',
          assetName: 'web-prod-01',
          assetIdentifier: 'web-prod-01.example.com',
          assetType: 'HOST',
          ecosystem: 'npm',
          packageName: 'lodash',
          version: '4.17.15',
          applicabilityState: 'APPLICABLE',
          computedImpactState: 'IMPACTED',
          impactState: 'IMPACTED',
          eligibleForFinding: true,
        },
      ],
    }));
    vi.spyOn(api, 'listFindings').mockResolvedValue(EMPTY_FINDINGS_PAGE);
    renderPage();
    await waitFor(() => expect(screen.getByText('web-prod-01')).toBeInTheDocument());
    expect(screen.getByRole('button', { name: /create findings/i })).toBeDisabled();
  });

  it('renders the Back to CVE button', () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockReturnValue(new Promise(() => {}));
    vi.spyOn(api, 'listFindings').mockReturnValue(new Promise(() => {}));
    renderPage();
    expect(screen.getByRole('button', { name: /back to cve/i })).toBeInTheDocument();
  });

  it('shows the ASSET / CI column header when table data is loaded', async () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue(buildCveDetail({
      matchedSoftware: [
        {
          componentId: 'cmp-1',
          assetId: 'asset-1',
          assetName: 'web-prod-01',
          assetIdentifier: 'web-prod-01.example.com',
          assetType: 'HOST',
          ecosystem: 'npm',
          packageName: 'lodash',
          version: '4.17.15',
          applicabilityState: 'APPLICABLE',
          computedImpactState: 'IMPACTED',
          impactState: 'IMPACTED',
          eligibleForFinding: true,
        },
      ],
    }));
    vi.spyOn(api, 'listFindings').mockResolvedValue(EMPTY_FINDINGS_PAGE);
    renderPage();
    await waitFor(() => expect(screen.getByText('ASSET / CI')).toBeInTheDocument());
  });
});
