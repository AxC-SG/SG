import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import { cveWorkbenchApi } from '../features/cve-workbench/api';
import { renderWithProviders } from '../test/test-utils';
import { SoftwareIdentityDetailPage } from './SoftwareIdentityDetailPage';

const EMPTY_CVE_PAGE = {
  summary: {
    reviewQueueCount: 0,
    applicableCount: 0,
    impactedCount: 0,
    underInvestigationCount: 0,
    resolvedCount: 0,
  },
  items: [],
  page: 0,
  size: 100,
  totalItems: 0,
  totalPages: 0,
};

const EMPTY_METADATA = {
  softwareIdentityId: 'si-1',
  owner: '',
  licensed: '',
  licenseType: '',
  supportGroup: '',
  recommendation: '',
};

const EMPTY_BOM_EVIDENCE = {
  documentCount: 0,
  componentCount: 0,
  evidenceCount: 0,
  vulnerabilityLinkCount: 0,
  componentsInWorkflow: 0,
  documents: [],
  components: [],
};

function buildDetail(overrides = {}) {
  return {
    id: 'si-1',
    displayName: 'lodash',
    canonicalKey: 'npm/lodash',
    normalizedKey: 'npm:lodash',
    assetTypes: ['HOST'],
    ecosystems: ['npm'],
    sourceSystems: ['sbom'],
    mappingConfirmed: false,
    needsEolMapping: false,
    assetCount: 2,
    componentCount: 2,
    versionCount: 1,
    eolComponentCount: 0,
    nearEolComponentCount: 0,
    unknownEolComponentCount: 0,
    openFindingCount: 0,
    openVulnerabilityCount: 0,
    bomEvidence: EMPTY_BOM_EVIDENCE,
    versions: [],
    assets: [],
    ...overrides,
  };
}

function mockSupportingQueries() {
  vi.spyOn(api, 'getSoftwareIdentityFindings').mockResolvedValue({ items: [], page: 0, size: 50, totalItems: 0, totalPages: 0 });
  vi.spyOn(api, 'getSoftwareIdentityMetadata').mockResolvedValue(EMPTY_METADATA);
  vi.spyOn(cveWorkbenchApi, 'listVulnRepoVulnerabilities').mockResolvedValue(EMPTY_CVE_PAGE);
}

describe('SoftwareIdentityDetailPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('opens the overview and navigates from summary cards', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail({ unknownEolComponentCount: 2 }));
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    expect(await screen.findByRole('heading', { name: 'Details' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'EOL & Lifecycle' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Overview' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getAllByText('2 unknown lifecycle')[0]).toHaveClass('status-unknown');
    fireEvent.click(screen.getByRole('button', { name: '0 Total CVEs' }));
    expect(await screen.findByText('No CVEs are currently matched to this software identity.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '1 Versions' }));
    expect(await screen.findByText('No versions are currently associated with this software identity.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Installed Assets/ })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.queryByRole('button', { name: /^Versions/ })).not.toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Version breakdown' })).toBeInTheDocument();
    expect(screen.getByText('No assets are currently associated with this software identity.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '← Back to Installed Software' })).toHaveClass('btn-secondary');
  });

  it('keeps overview widgets out of all other tabs and removes package intelligence', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail({ openFindingCount: 8 }));
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    expect(await screen.findByRole('heading', { name: 'Details' })).toBeInTheDocument();
    const sidebar = screen.getByRole('heading', { name: 'Remediation recommendation' }).closest('.software-component-support');
    expect(sidebar).toHaveTextContent('Needs Attention');
    expect(sidebar).toHaveTextContent('Ownership and Publisher');
    expect(sidebar).not.toHaveTextContent('EOL & Lifecycle');
    expect(screen.queryByText('Package intelligence')).not.toBeInTheDocument();
    for (const tab of ['Installed Assets', 'CVEs', 'Findings', 'Fixes']) {
      fireEvent.click(screen.getByRole('button', { name: new RegExp('^' + tab) }));
      expect(screen.queryByRole('heading', { name: 'Details' })).not.toBeInTheDocument();
      expect(screen.queryByRole('heading', { name: 'EOL & Lifecycle' })).not.toBeInTheDocument();
      expect(screen.queryByText('Needs Attention')).not.toBeInTheDocument();
      expect(screen.queryByRole('heading', { name: 'Remediation recommendation' })).not.toBeInTheDocument();
      expect(screen.queryByText('Ownership and Publisher')).not.toBeInTheDocument();
    }
  });

  it('filters installed assets by a clickable version count and supports searching and clearing', async () => {
    const version = (value: string) => ({ version: value, assetCount: 1, componentCount: 1, openFindingCount: 0, openVulnerabilityCount: 0, eolDate: '2026-11-01', isEol: true });
    const asset = (id: string, value: string) => ({ componentId: id, assetId: id, assetName: `host-${id}`, assetIdentifier: id, packageName: 'chrome', version: value, assetType: 'HOST', sourceSystem: 'servicenow', openFindingCount: 0, openVulnerabilityCount: 0 });
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail({ versions: [version('1.0.0'), version('2.0.0')], assets: [asset('a', '1.0.0'), asset('b', '2.0.0')] }));
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    fireEvent.click(await screen.findByRole('button', { name: /^Installed Assets/ }));
    expect(screen.queryByText('Installed Hosts')).not.toBeInTheDocument();
    expect(screen.queryByText('Rows')).not.toBeInTheDocument();
    expect(screen.getByText('EOL Date')).toBeInTheDocument();
    expect(screen.getAllByText('2026-11-01')).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: 'Show assets for version 1.0.0' }));
    expect(screen.getByRole('button', { name: 'host-a' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'host-b' })).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('textbox', { name: 'Search installed assets' }), { target: { value: 'no-match' } });
    expect(screen.getByText('No installed assets match these filters.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear asset filters' }));
    expect(screen.getByRole('button', { name: 'host-b' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^Installed Assets/ })).toHaveTextContent('2');
  });

  it('loads real findings by identity ID when product is missing', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail({ displayName: 'node-forge (npm)', product: null, openFindingCount: 9 }));
    mockSupportingQueries();
    const finding = { id: 'finding-1', displayId: 'F-NODE-FORGE', componentId: 'component-1', vulnerabilityId: 'CVE-2026-1234', packageName: 'node-forge', packageVersion: '1.4.0', severity: 'HIGH', status: 'OPEN' };
    vi.mocked(api.getSoftwareIdentityFindings).mockResolvedValue({ items: [finding], page: 0, size: 50, totalItems: 9, totalPages: 1 } as unknown as Awaited<ReturnType<typeof api.getSoftwareIdentityFindings>>);
    const broad = vi.spyOn(api, 'listFindings');
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    fireEvent.click(await screen.findByRole('button', { name: /^Findings/ }));
    expect(await screen.findByRole('button', { name: 'F-NODE-FORGE' })).toBeInTheDocument();
    expect(api.getSoftwareIdentityFindings).toHaveBeenCalledWith('si-1', 0, 50);
    expect(screen.getByRole('button', { name: /Findings\s*9/ })).toBeInTheDocument();
    expect(broad).not.toHaveBeenCalled();
  });

  it('uses the total count and paginates identity findings', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail({ product: null, openFindingCount: 51 }));
    mockSupportingQueries();
    const item = { id: 'first', displayId: 'F-FIRST', componentId: 'component-1', vulnerabilityId: 'CVE-2026-1234', packageName: 'node-forge', packageVersion: '1.4.0', severity: 'HIGH', status: 'OPEN' };
    const load = vi.mocked(api.getSoftwareIdentityFindings)
      .mockResolvedValueOnce({ items: [item], page: 0, size: 50, totalItems: 51, totalPages: 2 } as unknown as Awaited<ReturnType<typeof api.getSoftwareIdentityFindings>>)
      .mockResolvedValueOnce({ items: [{ ...item, id: 'last', displayId: 'F-LAST' }], page: 1, size: 50, totalItems: 51, totalPages: 2 } as unknown as Awaited<ReturnType<typeof api.getSoftwareIdentityFindings>>);
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    fireEvent.click(await screen.findByRole('button', { name: /^Findings/ }));
    expect(await screen.findByRole('button', { name: 'F-FIRST' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(await screen.findByRole('button', { name: 'F-LAST' })).toBeInTheDocument();
    expect(load).toHaveBeenCalledWith('si-1', 1, 50);
    expect(screen.getByRole('button', { name: /Findings\s*51/ })).toBeInTheDocument();
  });

  it('shows loading state while detail is fetching', () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockReturnValue(new Promise(() => {}));
    vi.spyOn(api, 'getSoftwareIdentityMetadata').mockReturnValue(new Promise(() => {}));
    vi.spyOn(cveWorkbenchApi, 'listVulnRepoVulnerabilities').mockReturnValue(new Promise(() => {}));
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    expect(screen.getByText('Loading software identity...')).toBeInTheDocument();
  });

  it('shows error message when detail fetch fails', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockRejectedValue(new Error('Not authorized'));
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    await waitFor(() =>
      expect(screen.getByText('Not authorized')).toBeInTheDocument()
    );
  });

  it('offers retry when the detail fetch fails', async () => {
    const load = vi.spyOn(api, 'getSoftwareIdentityDetail').mockRejectedValueOnce(new Error('Gateway timeout')).mockResolvedValue(buildDetail());
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Gateway timeout');
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('button', { name: '← Back to Installed Software' })).toBeInTheDocument();
    expect(load).toHaveBeenCalledTimes(2);
  });

  it('shows not-found message when detail resolves null', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(null as never);
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    await waitFor(() =>
      expect(screen.getByText('Software identity was not found.')).toBeInTheDocument()
    );
  });

  it('renders the software displayName as the title after detail loads', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail());
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    await waitFor(() =>
      expect(screen.getByRole('heading', { name: 'lodash', level: 2 })).toBeInTheDocument()
    );
    expect(screen.getByText(/Last updated/i)).toBeInTheDocument();
  });

  it('shows owner-team coverage across occurrences once it is canonical', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail({
      ownershipCoverage: { occurrences: 5, ownedOccurrences: 4, unownedOccurrences: 1, conflictOccurrences: 0, teamIds: ['t-1', 't-2', 't-3'] }
    }));
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    expect(await screen.findByText('3 teams · 1 unowned occurrence')).toBeInTheDocument();
  });

  it('softwareIdentityShowsTeamCoverageNotSingleOwner', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail({
      ownershipCoverage: { occurrences: 5, ownedOccurrences: 4, unownedOccurrences: 1, conflictOccurrences: 0, teamIds: ['t-1', 't-2', 't-3'] }
    }));
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    expect(await screen.findByText('3 teams · 1 unowned occurrence')).toBeInTheDocument();
    // There is no single global owner: the recorded owner and support group sit in collapsed evidence, with their source.
    expect(screen.queryByText('Owner')).not.toBeInTheDocument();
    expect(screen.queryByText('Support Group')).not.toBeInTheDocument();
    const evidence = screen.getByText('Observed ownership evidence').closest('details') as HTMLElement;
    expect(evidence).not.toHaveAttribute('open');
    expect(evidence).toHaveTextContent('Recorded owner');
    expect(evidence).toHaveTextContent('Recorded support group');
    expect(evidence).toHaveTextContent(/software metadata/i);
  });

  it('groups occurrences by owner team', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail({
      ownershipCoverage: { occurrences: 6, ownedOccurrences: 5, unownedOccurrences: 1, conflictOccurrences: 0, teamIds: ['t-1', 't-2'],
        byTeam: [{ teamId: 't-1', teamName: 'Payments', occurrences: 3 }, { teamId: 't-2', teamName: 'Platform', occurrences: 2 }] }
    }));
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    const list = await screen.findByRole('list', { name: 'Occurrences by owner team' });
    expect(list).toHaveTextContent('Payments: 3');
    expect(list).toHaveTextContent('Platform: 2');
    expect(list).toHaveTextContent('Unowned: 1');
  });

  it('keeps the single owner and support group fields while ownership is not canonical', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail());
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    expect(await screen.findByText('Owner')).toBeInTheDocument();
    expect(screen.getByText('Support Group')).toBeInTheDocument();
    expect(screen.queryByText('Observed ownership evidence')).not.toBeInTheDocument();
  });

  it('shows no owner-team row before CLOUD_BOM ownership is canonical', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail());
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    await waitFor(() => expect(screen.getByRole('heading', { name: 'lodash', level: 2 })).toBeInTheDocument());
    expect(screen.queryByText('Owner teams')).not.toBeInTheDocument();
  });

  it('renders vendor/product as title when both are present', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(
      buildDetail({ vendor: 'Lodash Corp', product: 'lodash' })
    );
    vi.spyOn(api, 'getSoftwareIdentityMetadata').mockResolvedValue(EMPTY_METADATA);
    vi.spyOn(cveWorkbenchApi, 'listVulnRepoVulnerabilities').mockResolvedValue(EMPTY_CVE_PAGE);
    vi.spyOn(api, 'getSoftwareIdentityFindings').mockResolvedValue({ items: [], page: 0, size: 200, totalItems: 0, totalPages: 0 });
    vi.spyOn(cveWorkbenchApi, 'getFixRecordsBySoftware').mockResolvedValue([]);
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    await waitFor(() =>
      expect(screen.getByText('Lodash Corp')).toBeInTheDocument()
    );
  });

  it('renders the Ownership and Publisher section heading', async () => {
    vi.spyOn(api, 'getSoftwareIdentityDetail').mockResolvedValue(buildDetail());
    mockSupportingQueries();
    renderWithProviders(<SoftwareIdentityDetailPage softwareIdentityId="si-1" />);
    await waitFor(() =>
      expect(screen.getByText('Ownership and Publisher')).toBeInTheDocument()
    );
  });
});
