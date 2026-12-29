import React from 'react';
import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { BreakdownBars } from './BreakdownBars';
import { CryptoInventoryReports } from './CryptoInventoryReports';
import { buildReportCards, evidenceGaps, expiryBucket, INITIAL_REPORTS_VIEW, type CryptoInventoryReport, type CryptoReportApplication, type CryptoReportComponent, type ReportBasis } from './cryptoReportModel';

let nextId = 0;
const component = (overrides: Partial<CryptoReportComponent> = {}): CryptoReportComponent => ({
  id: `crypto-${++nextId}`, application_id: 'app-1', application: 'Lab application', name: 'Example algorithm', asset_type: 'ALGORITHM',
  quantum_class: 'UNKNOWN', source_locations: '[{"path":"a"}]', ...overrides,
});
const application = (id: string, name: string, state: string, overrides: Partial<CryptoReportApplication> = {}): CryptoReportApplication => ({ id, name, state, ...overrides });
const report = (components: CryptoReportComponent[], applications: CryptoReportApplication[]): CryptoInventoryReport => ({ generatedAt: '2026-12-29T00:00:00Z', components, applications });
const apps = [
  application('app-1', 'Lab application', 'QUANTUM_VULNERABLE', { confidence: 50, library_status: 'UNKNOWN', blocker_count: 1 }),
  application('app-2', 'Second application', 'PQC_READY', { library_status: 'OK' }),
  application('app-3', 'SBOM-only application', 'NO_CRYPTO_EVIDENCE', { library_status: 'UPGRADE_NEEDED' }),
  application('app-4', 'New application', 'NOT_ASSESSED'),
];
const rows = (data: CryptoInventoryReport, id: string, basis: ReportBasis = 'applications') =>
  buildReportCards(data, basis).find(card => card.id === id)!.rows.map(row => [row.label, row.count]);

function Harness({ applicationId, onComponent = vi.fn(), onApplication = vi.fn() }: { applicationId?: string; onComponent?: (id: string) => void; onApplication?: (id: string) => void }) {
  const [view, setView] = React.useState(INITIAL_REPORTS_VIEW);
  return <CryptoInventoryReports applicationId={applicationId} view={view} onViewChange={setView} onComponent={onComponent} onApplication={onApplication} />;
}
afterEach(() => vi.restoreAllMocks());

describe('Crypto report model', () => {
  it('counts applications by default, so one large declaration list does not decide the ranking', () => {
    const data = report([
      ...Array.from({ length: 5 }, () => component({ name: 'SLH-DSA', algorithm_family: 'SLH-DSA' })),
      component({ name: 'RSA-2048', algorithm_family: 'RSA' }), component({ name: 'RSA', algorithm_family: 'RSA', application_id: 'app-2' }),
    ], apps);
    expect(rows(data, 'families')).toEqual([['RSA', 2], ['SLH-DSA', 1]]);
    expect(rows(data, 'families', 'declarations')).toEqual([['SLH-DSA', 5], ['RSA', 2]]);
  });
  it('keeps every status in risk order, including unassessed applications', () => {
    expect(rows(report([], apps), 'readiness')).toEqual([['Quantum-vulnerable', 1], ['No crypto evidence', 1], ['PQC-ready', 1], ['Not assessed', 1]]);
    expect(rows(report([], apps), 'libraries')).toEqual([['Upgrade needed', 1], ['Assessment incomplete', 1], ['PQC-capable', 1], ['Not assessed', 1]]);
  });
  it('lists only vulnerable or weak cryptography under what needs replacing', () => {
    const data = report([
      component({ quantum_class: 'QUANTUM_VULNERABLE', crypto_function_class: 'KEY_ESTABLISHMENT' }),
      component({ quantum_class: 'CLASSICALLY_WEAK', crypto_function_class: 'HASH_MAC' }),
      component({ quantum_class: 'PQC', crypto_function_class: 'SIGNATURE' }),
    ], apps);
    expect(rows(data, 'replace').map(row => row[0])).toEqual(['Hashes and MACs', 'Key establishment']);
  });
  it('does not treat libraries as unclassified, or keys with a known strength as missing a size', () => {
    expect(evidenceGaps(component({ asset_type: 'LIBRARY', quantum_class: undefined }))).toEqual([]);
    const key = { asset_type: 'RELATED_CRYPTO_MATERIAL', component_type: 'private-key', quantum_class: 'QUANTUM_VULNERABLE' };
    expect(evidenceGaps(component({ ...key, algorithm_name: 'Ed25519', key_strength: '255-bit curve' }))).toEqual([]);
    expect(evidenceGaps(component({ ...key, algorithm_name: 'DSA' }))).toEqual(['Key size or curve not supplied']);
    expect(evidenceGaps(component({ source_locations: '[]' }))).toEqual(['Not classified', 'Source location not supplied']);
  });
  it('names keys once and works before the backend sends algorithm families', () => {
    const key = { asset_type: 'RELATED_CRYPTO_MATERIAL', component_type: 'private-key' };
    const data = report([
      component({ ...key, algorithm_family: 'ML-DSA', key_strength: 'ML-DSA-65' }),
      component({ ...key, algorithm_family: 'RSA', key_strength: '2048 bits' }),
      component({ ...key, algorithm_name: 'DSA' }), component({ ...key }),
    ], apps);
    expect(rows(data, 'keys').map(row => row[0]).sort()).toEqual(['DSA · size not supplied', 'ML-DSA-65', 'Private key · algorithm not supplied', 'RSA · 2048 bits']);
  });
  it('handles expiry boundaries', () => {
    expect(expiryBucket(undefined, '2026-12-29')).toBe('Expiry not supplied');
    expect(expiryBucket('2026-12-28', '2026-12-29')).toBe('Expired');
    expect(expiryBucket('2026-12-29', '2026-12-29')).toBe('Within 30 days');
    expect(expiryBucket('2027-01-28', '2026-12-29')).toBe('Within 30 days');
    expect(expiryBucket('2027-01-29', '2026-12-29')).toBe('31–60 days');
  });
});

describe('Breakdown bars', () => {
  it('shows the share a bar stands for and collapses long lists', () => {
    const onSelect = vi.fn();
    renderWithProviders(<BreakdownBars total={200} unit="component" onSelect={onSelect} rows={Array.from({ length: 8 }, (_, i) => ({ key: `k${i}`, label: `Row ${i}`, count: i === 7 ? 1 : 50 }))} />);
    expect(screen.queryByText('Row 7')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show all 8' }));
    fireEvent.click(screen.getByRole('button', { name: 'Row 7: 1 component' }));
    expect(onSelect).toHaveBeenCalledWith('k7');
    expect(screen.getByRole('button', { name: 'Row 7: 1 component' })).toHaveTextContent('<1%');
    expect(screen.getByRole('button', { name: 'Row 0: 50 components' })).toHaveTextContent('25%');
  });
});

describe('Crypto inventory reports', () => {
  it('loads on demand, drills down with links, and toggles a row off', async () => {
    const algorithm = component();
    const request = vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue(report([algorithm], apps));
    const onComponent = vi.fn(), onApplication = vi.fn();
    renderWithProviders(<Harness onComponent={onComponent} onApplication={onApplication} />);
    expect(request).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Show reports' }));
    const family = await screen.findByRole('button', { name: 'Algorithm families, Example algorithm: 1 application' });
    fireEvent.click(family);
    expect(family).toHaveAttribute('aria-pressed', 'true');
    const details = within(screen.getByRole('region', { name: 'Report details' }));
    expect(details.queryByText('SBOM-only application')).not.toBeInTheDocument();
    fireEvent.click(details.getByRole('button', { name: 'Example algorithm' }));
    expect(onComponent).toHaveBeenCalledWith(algorithm.id);
    fireEvent.click(details.getAllByRole('button', { name: 'Lab application' })[0]);
    expect(onApplication).toHaveBeenCalledWith('app-1');
    fireEvent.click(family);
    expect(screen.queryByRole('region', { name: 'Report details' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'PQC readiness, No crypto evidence: 1 application' }));
    expect(screen.getByRole('button', { name: 'SBOM-only application' })).toBeInTheDocument();
    expect(screen.getByText('These applications have no CBOM declarations.')).toBeInTheDocument();
  });
  it('switches the declaration cards between applications and declarations', async () => {
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue(report([component(), component()], apps));
    renderWithProviders(<Harness />);
    fireEvent.click(screen.getByRole('button', { name: 'Show reports' }));
    await screen.findByRole('button', { name: 'Algorithm families, Example algorithm: 1 application' });
    fireEvent.click(screen.getByRole('button', { name: 'Declarations' }));
    expect(screen.getByRole('button', { name: 'Algorithm families, Example algorithm: 2 declarations' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'PQC readiness, PQC-ready: 1 application' })).toBeInTheDocument();
  });
  it('counts declarations inside one application and leaves out the application-level cards', async () => {
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue(report([component()], [apps[0]]));
    renderWithProviders(<Harness applicationId="app-1" />);
    fireEvent.click(screen.getByRole('button', { name: 'Show reports' }));
    expect(await screen.findByRole('button', { name: 'Algorithm families, Example algorithm: 1 declaration' })).toBeInTheDocument();
    expect(screen.queryByText('PQC readiness')).not.toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'Count reports by' })).not.toBeInTheDocument();
  });
  it('offers a retry when the report cannot be loaded', async () => {
    vi.spyOn(api, 'getCryptoInventoryReports').mockRejectedValue(new Error('down'));
    renderWithProviders(<Harness />);
    fireEvent.click(screen.getByRole('button', { name: 'Show reports' }));
    expect(await screen.findByText('Reports could not be loaded.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry reports' })).toBeInTheDocument();
  });
});
