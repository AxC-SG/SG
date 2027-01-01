import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, type ApplicationRiskSummary } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ApplicationsDashboard } from './ApplicationsDashboard';

const app: ApplicationRiskSummary = { assetId: 'a', assetName: 'Scoutgrid', assetIdentifier: 'urn:scoutgrid:application:a',
  businessCriticality: 'MEDIUM', bomTypes: ['SBOM', 'CBOM', 'AI_BOM'], totalComponents: 20, vulnerableComponents: 0,
  eolComponents: 0, criticalCveCount: 0, highCveCount: 0, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 0,
  riskScore: 0, riskLevel: 'NONE', lastIngestedAt: null, findingCount: 0, cryptoComponents: 17,
  cryptoFindingCount: 6, declaredAiComponents: 1, cryptoRiskScore: 0, evaluationStatus: 'IN_PROGRESS' };
describe('ApplicationsDashboard coverage', () => {
  afterEach(() => vi.restoreAllMocks());
  it('shows pending evaluation and separates crypto findings and declared AI resources from CVEs', async () => {
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([app]);
    renderWithProviders(<ApplicationsDashboard />);
    expect(await screen.findByText('Evaluation in progress')).toBeInTheDocument();
    expect(screen.getByText(/17 cryptographic assets · 6 open crypto policy findings/)).toBeInTheDocument();
    expect(screen.getByText(/1 declared AI resources/)).toBeInTheDocument();
    expect(screen.getByText('Scout Risk Score / 10')).toBeInTheDocument();
  });
  it('combines the risk dropdown with readiness and removes criticality from the list', async () => {
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([
      { ...app, assetId: 'weak', assetName: 'Weak app', businessCriticality: 'HIGH', pqcState: 'CLASSICALLY_WEAK', pqcConfidence: 100, riskLevel: 'HIGH' },
      { ...app, assetId: 'ready', assetName: 'Ready app', businessCriticality: 'LOW', pqcState: 'PQC_READY', pqcConfidence: 100 },
      { ...app, assetId: 'unknown', assetName: 'Unassessed app', businessCriticality: 'HIGH', pqcState: null },
    ]);
    renderWithProviders(<ApplicationsDashboard />);
    fireEvent.click(await screen.findByRole('button', { name: /View all/ }));
    expect(screen.queryByRole('combobox', { name: 'Criticality filter' })).not.toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Criticality' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'HIGH' })).not.toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'Risk score filter' }), { target: { value: 'HIGH' } });
    expect(screen.getByText('1 of 3 applications')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'PQC readiness filter' }), { target: { value: 'CLASSICALLY_WEAK' } });
    expect(screen.getByText('1 of 3 applications')).toBeInTheDocument();
    const table = screen.getByRole('table');
    expect(within(table).getByRole('button', { name: 'Weak app' })).toBeInTheDocument();
    expect(within(table).queryByRole('button', { name: 'Ready app' })).not.toBeInTheDocument();
    expect(within(table).getByText('100%').closest('td')).toHaveClass('application-confidence-cell');
    expect(within(table).getByText('Classically weak').closest('td')).toHaveClass('application-readiness-cell');
    fireEvent.change(screen.getByRole('combobox', { name: 'Risk score filter' }), { target: { value: 'LOW' } });
    expect(screen.getByText('No applications match the selected filter.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByText('3 of 3 applications')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'PQC readiness filter' }), { target: { value: 'NOT_ASSESSED' } });
    expect(screen.getByText('1 of 3 applications')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByRole('button', { name: 'Unassessed app' })).toBeInTheDocument();
  });

  it.each([
    ['PQC_READY', 'PQC-ready'], ['IN_TRANSITION', 'In transition'],
    ['QUANTUM_VULNERABLE', 'Quantum-vulnerable'], ['CLASSICALLY_WEAK', 'Classically weak'],
    ['INSUFFICIENT_EVIDENCE', 'Insufficient evidence'], ['NO_CRYPTO_EVIDENCE', 'No crypto evidence'],
  ] as const)('opens matching applications from the %s summary count', async (state, label) => {
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([
      { ...app, assetId: 'matching', assetName: 'Matching application', pqcState: state },
      { ...app, assetId: 'other', assetName: 'Other application', pqcState: null },
    ]);
    renderWithProviders(<ApplicationsDashboard />);
    fireEvent.click(await screen.findByRole('button', { name: `Show 1 ${label} applications` }));
    expect(screen.getByRole('heading', { name: 'All Applications' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'PQC readiness filter' })).toHaveValue(state);
    expect(screen.getByText('1 of 2 applications')).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getByRole('button', { name: 'Matching application' })).toBeInTheDocument();
    expect(within(screen.getByRole('table')).queryByRole('button', { name: 'Other application' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByText('2 of 2 applications')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '← Back' }));
    fireEvent.click(screen.getByRole('button', { name: /View all/ }));
    expect(screen.getByRole('combobox', { name: 'PQC readiness filter' })).toHaveValue('');
  });

  it('opens the applications a BOM report row counts, by readiness or library coverage', async () => {
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([
      { ...app, assetId: 'old', assetName: 'Old libraries' }, { ...app, assetId: 'new', assetName: 'New libraries' }, { ...app, assetId: 'none', assetName: 'Never assessed' },
    ]);
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue({ generatedAt: '2026-12-30T00:00:00Z', components: [], applications: [
      { id: 'old', name: 'Old libraries', state: 'IN_TRANSITION', library_status: 'UPGRADE_NEEDED' },
      { id: 'new', name: 'New libraries', state: 'PQC_READY', library_status: 'OK' }, { id: 'none', name: 'Never assessed', state: 'NOT_ASSESSED' },
    ] });
    renderWithProviders(<ApplicationsDashboard />, { route: '/inventory/sbom?library=UPGRADE_NEEDED' });
    expect(await screen.findByText('1 of 3 applications')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Old libraries' })).toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'Library coverage filter' }), { target: { value: 'NOT_ASSESSED' } });
    expect(screen.getByRole('button', { name: 'Never assessed' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Old libraries' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByText('3 of 3 applications')).toBeInTheDocument();
  });

  it('opens the applications a framework row counts and says why', async () => {
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([
      { ...app, assetId: 'rsa', assetName: 'Uses RSA' }, { ...app, assetId: 'ready', assetName: 'Uses ML-KEM' }, { ...app, assetId: 'late', assetName: 'Just added' },
    ]);
    const framework = { title: 'NIST IR 8547', source: 's', total: 2, aligned: 1, notAligned: 1, unknown: 0, alignedPercent: 50, evidencePercent: 100 };
    vi.spyOn(api, 'getCbomFrameworkCoverage').mockResolvedValue({ generatedAt: '2027-01-01T00:00:00Z', resultsVersion: 1, rulePackageVersion: '2.4.0', frameworks: [
      { ...framework, id: 'NIST-IR-8547', name: 'NIST', applications: [
        { id: 'rsa', name: 'Uses RSA', result: 'NOT_ALIGNED', reasons: ['1 RSA asset.'] }, { id: 'ready', name: 'Uses ML-KEM', result: 'ALIGNED', reasons: [] }] },
      { ...framework, id: 'CNSA-2.0', name: 'NSA', applications: [
        { id: 'rsa', name: 'Uses RSA', result: 'NOT_ALIGNED', reasons: ['RSA is not in CNSA 2.0.'] }, { id: 'ready', name: 'Uses ML-KEM', result: 'UNKNOWN', reasons: ['Key size missing.'] }] },
    ] });
    renderWithProviders(<ApplicationsDashboard />, { route: '/inventory/sbom?framework=NIST-IR-8547%3ANOT_ALIGNED' });
    expect(await screen.findByText('1 of 3 applications')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Uses RSA' })).toBeInTheDocument();
    // One column for every framework, filtered or not.
    expect(screen.getAllByRole('columnheader', { name: /framework|nist|nsa/i }).map(header => header.textContent)).toEqual(['Frameworks']);
    expect(screen.getByRole('button', { name: 'Uses RSA' }).closest('tr')).toHaveTextContent('NIST: Not alignedNSA: Not aligned');
    expect(screen.getByText('RSA is not in CNSA 2.0.')).toBeInTheDocument();
    expect(within(screen.getByRole('group', { name: 'NSA' })).getAllByRole('option')).toHaveLength(3);
    expect(screen.getByText('1 RSA asset.')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'Framework filter' }), { target: { value: 'NIST-IR-8547:UNKNOWN' } });
    expect(screen.getByRole('button', { name: 'Just added' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByText('3 of 3 applications')).toBeInTheDocument();
    expect(screen.getAllByRole('columnheader', { name: /framework|nist|nsa/i }).map(header => header.textContent)).toEqual(['Frameworks']);
    expect(screen.getByRole('button', { name: 'Uses ML-KEM' }).closest('tr')).toHaveTextContent('NIST: AlignedNSA: Unknown');
  });

  it('opens an empty filtered list when a readiness count is zero', async () => {
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([app]);
    renderWithProviders(<ApplicationsDashboard />);
    fireEvent.click(await screen.findByRole('button', { name: 'Show 0 In transition applications' }));
    expect(screen.getByRole('combobox', { name: 'PQC readiness filter' })).toHaveValue('IN_TRANSITION');
    expect(screen.getByText('0 of 1 applications')).toBeInTheDocument();
    expect(screen.getByText('No applications match the selected filter.')).toBeInTheDocument();
  });

});
