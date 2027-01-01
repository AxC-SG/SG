import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, type ApplicationRiskSummary, type BomComponentSummaryItem, type AiBomDeclaredResource } from '../../api/client';
import type { Finding } from '../findings/types';
import { renderWithProviders } from '../../test/test-utils';
import { ApplicationDetailPanel } from './ApplicationDetailPanel';

vi.mock('./BomComponentDetailPanel', () => ({ BomComponentDetailPanel: ({ componentId, initialVersion, onClose }: { componentId: string; initialVersion?: string; onClose: () => void }) => <div>Software details {componentId}{initialVersion && <span>Selected version {initialVersion}</span>}<button onClick={onClose}>Return to dependencies</button></div> }));
vi.mock('../cbom/CbomComponentDetailPanel', () => ({ CbomComponentDetailPanel: ({ componentId }: { componentId: string }) => <div>Crypto details {componentId}</div> }));
const app: ApplicationRiskSummary = { assetId: 'app', assetName: 'Scoutgrid', assetIdentifier: 'urn:app', businessCriticality: 'MEDIUM', bomTypes: ['SBOM','AI_BOM','CBOM'], totalComponents: 4, vulnerableComponents: 1, eolComponents: 1, criticalCveCount: 0, highCveCount: 1, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 1, riskScore: 7, riskLevel: 'HIGH', lastIngestedAt: null, findingCount: 1, declaredAiComponents: 1, cryptoComponents: 1, cryptoFindingCount: 1, evaluationStatus: 'EVALUATED_WITH_GAPS' };
function component(id: string, changes: Partial<BomComponentSummaryItem> = {}): BomComponentSummaryItem {
  return { componentId: id, packageName: id, version: '1', purl: `pkg:npm/${id}@1`, ecosystem: 'NPM', license: 'MIT', assetId: 'app', assetName: 'Scoutgrid', bomTypes: ['SBOM'], bomEvidenceState: 'SUPPORTED', isEol: false, eolDate: null, criticalCveCount: 0, highCveCount: 0, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 0, correlationState: 'UNCHECKED', riskLevel: 'NONE', findingCount: 0, criticalFindingCount: 0, highFindingCount: 0, ...changes };
}
const rows = [component('vulnerable-lib', { totalCveCount: 1, highCveCount: 1, riskLevel: 'HIGH', isEol: true }), component('safe-lib', { ecosystem: 'MAVEN', license: 'Apache-2.0', eolDate: '2030-01-01' }), component('crypto-key', { ecosystem: 'crypto', license: null, bomTypes: ['CBOM'], riskLevel: 'LOW' }), component('ai-model', { ecosystem: 'AI', license: null, bomTypes: ['AI_BOM'] }), component('foreign', { assetId: 'other' })];
describe('Application detail interactions', () => {
  beforeEach(() => {
    vi.spyOn(api, 'listBomComponentSummaries').mockResolvedValue(rows);
    vi.spyOn(api, 'getApplicationCves').mockResolvedValue([]);
    vi.spyOn(api, 'listAiBomDeclaredResources').mockResolvedValue([{ id: 'model-1', bomComponentId: 'ai-model', name: 'GPT fixture', resourceKind: 'MODEL', deploymentState: 'UNVERIFIED', version: '1' } as AiBomDeclaredResource]);
    vi.spyOn(api, 'getApplicationFindings').mockResolvedValue({ items: [{ id: 'f', displayId: 'FND-123', packageName: 'vulnerable-lib', packageVersion: '1', severity: 'HIGH', status: 'OPEN', source: 'NVD', vulnerabilityId: 'CVE-2099-1', firstObservedAt: '2026-12-01T00:00:00Z' } as Finding], page: 0, size: 50, totalItems: 1, totalPages: 1 });
  });
  afterEach(() => vi.restoreAllMocks());
  it('shows expired certificates immediately after EOL in risk summary and opens the scoped certificate list', async () => {
    vi.mocked(api.listBomComponentSummaries).mockResolvedValue([
      component('expired', { packageName: 'expired-tls', ecosystem: 'crypto', bomTypes: ['CBOM'], expiredCertificate: true }),
      component('current', { packageName: 'current-tls', ecosystem: 'crypto', bomTypes: ['CBOM'], expiredCertificate: false }),
      component('foreign-cert', { packageName: 'foreign-tls', assetId: 'other', expiredCertificate: true }),
    ]);
    renderWithProviders(<ApplicationDetailPanel app={{ ...app, expiredCertificates: 1 }} onBack={vi.fn()} />);
    const summary = screen.getByRole('heading', { name: 'Risk Summary' }).parentElement!;
    const label = within(summary).getByText('Expired certificates', { exact: true });
    const row = label.parentElement!;
    expect(row.previousElementSibling).toHaveTextContent('EOL components');
    fireEvent.click(within(row).getByRole('button', { name: '1' }));
    expect(await screen.findByRole('button', { name: 'expired-tls' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'current-tls' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'foreign-tls' })).not.toBeInTheDocument();
  });
  it('loads only the selected application and reuses the result when opening Depends on', async () => {
    renderWithProviders(<ApplicationDetailPanel app={app} onBack={vi.fn()} />);
    await waitFor(() => expect(api.listBomComponentSummaries).toHaveBeenCalledWith('app'));
    fireEvent.click(screen.getByRole('button', { name: /^Depends on/ }));
    await screen.findByText('Showing 1–4 of 4 components');
    expect(api.listBomComponentSummaries).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Overview' }));
    fireEvent.click(screen.getByRole('button', { name: /^Depends on/ }));
    await screen.findByText('Showing 1–4 of 4 components');
    expect(api.listBomComponentSummaries).toHaveBeenCalledTimes(1);
  });

  it('opens the vulnerable subset from counts and opens the selected software component', async () => {
    renderWithProviders(<ApplicationDetailPanel app={app} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Vulnerable: 1' }));
    const link = await screen.findByRole('button', { name: 'vulnerable-lib' });
    expect(screen.queryByRole('button', { name: 'safe-lib' })).not.toBeInTheDocument();
    fireEvent.click(link);
    expect(screen.getByText('Software details vulnerable-lib')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Return to dependencies' }));
    expect(await screen.findByRole('button', { name: 'vulnerable-lib' })).toBeInTheDocument();
  });
  it('keeps the assessment panel inside Depends on and opens it from the reassess action', async () => {
    vi.spyOn(api, 'getApplicationEvaluationStatus').mockResolvedValue({ activeBomCount: 1, jobs: [], lastAssessedAt: null });
    renderWithProviders(<ApplicationDetailPanel app={app} onBack={vi.fn()} />);
    expect(screen.queryByText('Application assessment')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Components: 4' }));
    expect(screen.queryByText('Application assessment')).not.toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Reassess application' }));
    expect(await screen.findByText('Application assessment')).toBeInTheDocument();
  });
  it('counts a component once when it is repeated across BOM evidence rows', async () => {
    vi.mocked(api.listBomComponentSummaries).mockResolvedValue([...rows, { ...rows[0], bomTypes: ['SBOM', 'VENDOR'] }]);
    renderWithProviders(<ApplicationDetailPanel app={{ ...app, totalComponents: 4 }} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Components: 4' }));
    expect(await screen.findByText('Showing 1–4 of 4 components')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'vulnerable-lib' })).toHaveLength(1);
  });
  it('uses the BOM Components columns and combines shared facets and column filters within the application', async () => {
    renderWithProviders(<ApplicationDetailPanel app={app} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Components: 4' }));
    await screen.findByRole('button', { name: 'safe-lib' });
    const table = screen.getByRole('table');
    for (const name of ['Component', 'Version', 'Ecosystem', 'BOM Types', 'Applications', 'Dependencies', 'Risk', 'CVEs', 'Findings', 'License']) {
      expect(within(table).getByRole('columnheader', { name })).toBeInTheDocument();
    }
    fireEvent.change(screen.getByRole('combobox', { name: 'Ecosystem filter' }), { target: { value: 'npm' } });
    expect(screen.queryByRole('button', { name: 'safe-lib' })).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'Risk level filter' }), { target: { value: 'HIGH' } });
    fireEvent.click(screen.getByLabelText('Filter BOM Evidence'));
    fireEvent.click(within(await screen.findByRole('group', { name: 'BOM Evidence filter options' })).getByRole('checkbox', { name: 'Supported' }));
    fireEvent.click(screen.getByLabelText('Filter Correlation'));
    fireEvent.click(within(await screen.findByRole('group', { name: 'Correlation filter options' })).getByRole('checkbox', { name: 'Not evaluated' }));
    fireEvent.click(screen.getByLabelText('Filter Lifecycle'));
    fireEvent.click(within(await screen.findByRole('group', { name: 'Lifecycle filter options' })).getByRole('checkbox', { name: 'EOL' }));
    expect(screen.getByRole('button', { name: 'vulnerable-lib' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByRole('button', { name: 'safe-lib' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'foreign' })).not.toBeInTheDocument();
  });
  it('groups versions only within the application and retains version navigation and filters on return', async () => {
    vi.mocked(api.listBomComponentSummaries).mockResolvedValue([
      component('lib-v1', { packageName: 'shared-lib', purl: 'pkg:npm/shared-lib@1.0', version: '1.0', totalCveCount: 1, riskLevel: 'HIGH' }),
      component('lib-v2', { packageName: 'shared-lib', purl: 'pkg:npm/shared-lib@2.0', version: '2.0' }),
      component('foreign-v3', { packageName: 'shared-lib', purl: 'pkg:npm/shared-lib@3.0', version: '3.0', assetId: 'other', assetName: 'Other application', license: 'Foreign-only license', totalCveCount: 99, riskLevel: 'CRITICAL' }),
    ]);
    renderWithProviders(<ApplicationDetailPanel app={{ ...app, totalComponents: 2 }} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Components: 2' }));
    await screen.findByRole('button', { name: 'shared-lib' });
    expect(screen.getByText(/^Showing 1–1 of 1 components/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Show 1 applications for shared-lib' })).toBeInTheDocument();
    expect(screen.queryByText('Foreign-only license')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '3.0' })).not.toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText('Filter component name…'), { target: { value: 'shared' } });
    fireEvent.click(screen.getByRole('button', { name: '2.0' }));
    expect(screen.getByText('Selected version 2.0')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Return to dependencies' }));
    expect(screen.getByPlaceholderText('Filter component name…')).toHaveValue('shared');
    expect(screen.getByRole('button', { name: 'shared-lib' })).toBeInTheDocument();
  });
  it('provides AI context and routes AI BOM and CBOM dependency filters to their own rows', async () => {
    renderWithProviders(<ApplicationDetailPanel app={app} onBack={vi.fn()} />);
    expect(screen.getByText(/Runtime deployment, policy violations and AI risk require observed evidence/)).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: 'GPT fixture' })).toHaveAttribute('href', '/inventory/ai/declared-resources/model-1');
    fireEvent.click(screen.getByRole('button', { name: 'View AI BOM dependencies' }));
    expect(await screen.findByRole('button', { name: 'ai-model' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'safe-lib' })).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'BOM type filter' }), { target: { value: 'CBOM' } });
    fireEvent.click(screen.getByRole('button', { name: 'crypto-key' }));
    expect(screen.getByText('Crypto details crypto-key')).toBeInTheDocument();
  });
  it('aggregates vulnerable software, crypto and AI components without counting findings twice', async () => {
    vi.mocked(api.listBomComponentSummaries).mockResolvedValue(rows.map(row => row.componentId === 'crypto-key' ? { ...row, findingCount: 2 } : row.componentId === 'ai-model' ? { ...row, findingCount: 1 } : row));
    renderWithProviders(<ApplicationDetailPanel app={{ ...app, vulnerableComponents: 3 }} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Vulnerable: 3' }));
    expect(await screen.findByRole('button', { name: 'crypto-key' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'ai-model' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'vulnerable-lib' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'safe-lib' })).not.toBeInTheDocument();
    expect(screen.getByText('Showing 1–3 of 3 components')).toBeInTheDocument();
  });

  it('shows all affected versions without a CVE column', async () => {
    const exposure = (version: string, externalId: string, state = 'AFFECTED') => ({ componentId: version, version, externalId, state });
    vi.mocked(api.getApplicationFindings).mockResolvedValue({ items: [{ id: 'group', displayId: 'F-GROUP', packageName: 'lib', packageVersion: '1.0', source: 'NVD', severity: 'HIGH', status: 'OPEN', firstObservedAt: '2026-12-01T00:00:00Z', exposures: [exposure('1.0', 'CVE-2099-1001'), exposure('2.0', 'CVE-2099-1001'), exposure('2.0', 'CVE-2099-1002'), exposure('0.1', 'CVE-2099-1000', 'CLEARED')] } as Finding], page: 0, size: 50, totalItems: 1, totalPages: 1 });
    renderWithProviders(<ApplicationDetailPanel app={app} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Software findings: 1' }));
    const row = (await screen.findByRole('link', { name: 'F-GROUP' })).closest('tr')!;
    expect(screen.queryByRole('columnheader', { name: /CVE/ })).not.toBeInTheDocument();
    expect(within(row).getByText('1.0, 2.0')).toBeInTheDocument();
    expect(within(row).queryByText('NVD')).not.toBeInTheDocument();
    expect(within(row).queryByText(/CVE-2099-1000/)).not.toBeInTheDocument();
  });

  it('opens software findings from the count and links each finding to its detail page', async () => {
    renderWithProviders(<ApplicationDetailPanel app={app} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Software findings: 1' }));
    expect(await screen.findByRole('link', { name: 'FND-123' })).toHaveAttribute('href', expect.stringContaining('FND-123'));
    expect(screen.queryByText('CVE-2099-1')).not.toBeInTheDocument();
    expect(screen.queryByText('NVD')).not.toBeInTheDocument();
    expect(api.getApplicationFindings).toHaveBeenCalledWith('app', 0, 50);
  });
  it('shows one vulnerability row per CVE while retaining all matched software', async () => {
    vi.mocked(api.getApplicationCves).mockResolvedValue([
      { vulnerabilityId: 'v1', componentId: 'c1', externalId: 'CVE-2099-1', severity: 'HIGH', cvssScore: 8, epssScore: 0.2, packageName: 'first-lib', version: '1.0', lastEvaluatedAt: null },
      { vulnerabilityId: 'v1', componentId: 'c2', externalId: 'CVE-2099-1', severity: 'HIGH', cvssScore: 8, epssScore: 0.2, packageName: 'second-lib', version: '2.0', lastEvaluatedAt: null },
    ]);
    renderWithProviders(<ApplicationDetailPanel app={{ ...app, totalCveCount: 1 }} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'CVEs: 1' }));
    const row = (await screen.findByRole('link', { name: 'CVE-2099-1' })).closest('tr')!;
    expect(row).toHaveTextContent('first-lib, second-lib');
    expect(row).toHaveTextContent('1.0, 2.0');
    expect(screen.getAllByRole('link', { name: 'CVE-2099-1' })).toHaveLength(1);
  });
});
