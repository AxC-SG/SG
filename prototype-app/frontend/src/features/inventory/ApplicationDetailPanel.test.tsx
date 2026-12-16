import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, type ApplicationRiskSummary, type BomComponentSummaryItem, type AiBomDeclaredResource } from '../../api/client';
import type { Finding } from '../findings/types';
import { renderWithProviders } from '../../test/test-utils';
import { ApplicationDetailPanel } from './ApplicationDetailPanel';

vi.mock('./BomComponentDetailPanel', () => ({ BomComponentDetailPanel: ({ componentId, onClose }: { componentId: string; onClose: () => void }) => <div>Software details {componentId}<button onClick={onClose}>Return to dependencies</button></div> }));
vi.mock('../cbom/CbomComponentDetailPanel', () => ({ CbomComponentDetailPanel: ({ componentId }: { componentId: string }) => <div>Crypto details {componentId}</div> }));
const app: ApplicationRiskSummary = { assetId: 'app', assetName: 'Scoutgrid', assetIdentifier: 'urn:app', businessCriticality: 'MEDIUM', bomTypes: ['SBOM','AI_BOM','CBOM'], totalComponents: 4, vulnerableComponents: 1, eolComponents: 1, criticalCveCount: 0, highCveCount: 1, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 1, riskScore: 7, riskLevel: 'HIGH', lastIngestedAt: null, findingCount: 1, declaredAiComponents: 1, cryptoComponents: 1, cryptoFindingCount: 1, evaluationStatus: 'EVALUATED_WITH_GAPS' };
function component(id: string, changes: Partial<BomComponentSummaryItem> = {}): BomComponentSummaryItem {
  return { componentId: id, packageName: id, version: '1', purl: `pkg:npm/${id}@1`, ecosystem: 'NPM', license: 'MIT', assetId: 'app', assetName: 'Scoutgrid', bomTypes: ['SBOM'], bomEvidenceState: 'SUPPORTED', isEol: false, eolDate: null, criticalCveCount: 0, highCveCount: 0, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 0, correlationState: 'UNCHECKED', riskLevel: 'NONE', findingCount: 0, criticalFindingCount: 0, highFindingCount: 0, ...changes };
}
const rows = [component('vulnerable-lib', { totalCveCount: 1, highCveCount: 1, riskLevel: 'HIGH', isEol: true }), component('safe-lib', { ecosystem: 'MAVEN', license: 'Apache-2.0', eolDate: '2030-01-01' }), component('crypto-key', { ecosystem: 'crypto', license: null, bomTypes: ['CBOM'], riskLevel: 'LOW' }), component('ai-model', { ecosystem: 'AI', license: null, bomTypes: ['AI_BOM'] }), component('foreign', { assetId: 'other' })];
describe('Application detail interactions', () => {
  beforeEach(() => {
    vi.spyOn(api, 'listBomComponents').mockResolvedValue(rows);
    vi.spyOn(api, 'getApplicationCves').mockResolvedValue([]);
    vi.spyOn(api, 'listAiBomDeclaredResources').mockResolvedValue([{ id: 'model-1', bomComponentId: 'ai-model', name: 'GPT fixture', resourceKind: 'MODEL', deploymentState: 'UNVERIFIED', version: '1' } as AiBomDeclaredResource]);
    vi.spyOn(api, 'getApplicationFindings').mockResolvedValue({ items: [{ id: 'f', displayId: 'FND-123', packageName: 'vulnerable-lib', packageVersion: '1', severity: 'HIGH', status: 'OPEN', source: 'NVD', vulnerabilityId: 'CVE-2099-1', firstObservedAt: '2026-12-01T00:00:00Z' } as Finding], page: 0, size: 50, totalItems: 1, totalPages: 1 });
  });
  afterEach(() => vi.restoreAllMocks());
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
  it('combines checkbox column filters, supports multiple licenses, and clears all filters', async () => {
    renderWithProviders(<ApplicationDetailPanel app={app} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Components: 4' }));
    await screen.findByRole('button', { name: 'safe-lib' });
    fireEvent.click(screen.getByLabelText('Filter License'));
    const licenses = await screen.findByRole('group', { name: 'License filter options' });
    fireEvent.click(within(licenses).getByRole('checkbox', { name: 'MIT' }));
    fireEvent.click(within(licenses).getByRole('checkbox', { name: 'Apache-2.0' }));
    expect(screen.getByRole('button', { name: 'safe-lib' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'crypto-key' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Filter Classifier'));
    fireEvent.click(within(await screen.findByRole('group', { name: 'Classifier filter options' })).getByRole('checkbox', { name: 'NPM' }));
    expect(screen.queryByRole('button', { name: 'safe-lib' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Filter Risk'));
    const riskMenu = await screen.findByRole('group', { name: 'Risk filter options' });
    fireEvent.click(within(riskMenu).getByRole('checkbox', { name: 'CRITICAL' }));
    expect(screen.getByText('No components match the current filters.')).toBeInTheDocument();
    fireEvent.click(within(riskMenu).getByRole('checkbox', { name: 'HIGH' }));
    fireEvent.click(screen.getByLabelText('Filter EOL'));
    fireEvent.click(within(await screen.findByRole('group', { name: 'EOL filter options' })).getByRole('checkbox', { name: 'EOL' }));
    expect(screen.getByRole('button', { name: 'vulnerable-lib' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByRole('button', { name: 'safe-lib' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'foreign' })).not.toBeInTheDocument();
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
    vi.mocked(api.listBomComponents).mockResolvedValue(rows.map(row => row.componentId === 'crypto-key' ? { ...row, findingCount: 2 } : row.componentId === 'ai-model' ? { ...row, findingCount: 1 } : row));
    renderWithProviders(<ApplicationDetailPanel app={{ ...app, vulnerableComponents: 3 }} onBack={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Vulnerable: 3' }));
    expect(await screen.findByRole('button', { name: 'crypto-key' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'ai-model' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'vulnerable-lib' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'safe-lib' })).not.toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Vulnerable: 3' })).toHaveLength(2);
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
});
