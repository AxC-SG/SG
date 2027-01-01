import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, type BomComponentSummaryItem, type CbomFrameworkCoverage } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { BreakdownBars } from './BreakdownBars';
import { BomReports } from './BomReports';
import { buildReportCards, evidenceGaps, expiryBucket, type CryptoInventoryReport, type CryptoReportApplication, type CryptoReportComponent } from './cryptoReportModel';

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
const rows = (data: CryptoInventoryReport, id: string) =>
  buildReportCards(data).find(card => card.id === id)!.rows.map(row => [row.label, row.count]);

const item = (componentId: string, overrides: Partial<BomComponentSummaryItem> = {}) => ({ componentId, packageName: componentId, ecosystem: 'npm', license: 'MIT',
  assetId: 'app-1', assetName: 'Lab application', bomTypes: ['SBOM'], ...overrides }) as BomComponentSummaryItem;

const framework = (id: string, name: string, aligned: number, notAligned: number, unknown: number): CbomFrameworkCoverage['frameworks'][number] => {
  const decided = aligned + notAligned, total = decided + unknown;
  return { id, name, title: id, source: 'Source', citationUrl: 'https://example.test/', total, aligned, notAligned, unknown,
    alignedPercent: decided ? Math.round(aligned / decided * 100) : null, evidencePercent: Math.round(decided / total * 100), applications: [] };
};
const coverage = (...frameworks: CbomFrameworkCoverage['frameworks']): CbomFrameworkCoverage => ({ generatedAt: '2027-01-01T00:00:00Z', resultsVersion: 1, rulePackageVersion: '2.4.0', frameworks });
beforeEach(() => { vi.spyOn(api, 'getCbomFrameworkCoverage').mockResolvedValue(coverage(framework('NIST-IR-8547', 'NIST', 1, 3, 4), framework('CNSA-2.0', 'NSA', 0, 0, 8))); });
afterEach(() => vi.restoreAllMocks());

describe('Crypto report model', () => {
  it('counts components and says how many applications hold them, so one large declaration list is visible as such', () => {
    const data = report([
      ...Array.from({ length: 5 }, () => component({ name: 'SLH-DSA', algorithm_family: 'SLH-DSA' })),
      component({ name: 'RSA-2048', algorithm_family: 'RSA' }), component({ name: 'RSA', algorithm_family: 'RSA', application_id: 'app-2' }),
    ], apps);
    const families = buildReportCards(data).find(card => card.id === 'families')!;
    expect(families.rows.map(row => [row.label, row.count, row.applications])).toEqual([['SLH-DSA', 5, 1], ['RSA', 2, 2]]);
    expect(families.total).toBe(7);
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
    expect(expiryBucket('2026-12-29', '2026-12-29')).toBe('Expires in 7 days');
    expect(expiryBucket('2027-01-05T18:30:00Z', '2026-12-29')).toBe('Expires in 7 days');
    expect(expiryBucket('2027-01-06', '2026-12-29')).toBe('Expires in 30 days');
    expect(expiryBucket('2027-01-28', '2026-12-29')).toBe('Expires in 30 days');
    expect(expiryBucket('2027-01-29', '2026-12-29')).toBe('31–60 days');
  });
  it('always shows the 7 and 30 day expiry rows once a certificate is declared', () => {
    const expiry = (...dates: string[]) => buildReportCards(report(dates.map(not_after => component({ asset_type: 'CERTIFICATE', not_after })), apps))
      .find(card => card.id === 'expiry')!.rows.map(row => [row.label, row.count, row.applications]);
    expect(expiry('2020-01-01')).toEqual([['Expired', 1, 1], ['Expires in 7 days', 0, undefined], ['Expires in 30 days', 0, undefined]]);
    const day = (offset: number) => new Date(Date.parse(report([], apps).generatedAt.slice(0, 10)) + offset * 86400000).toISOString();
    expect(expiry(day(3), day(8), day(30))).toEqual([['Expires in 7 days', 1, 1], ['Expires in 30 days', 2, 1]]);
    expect(expiry()).toEqual([]);
  });
});

describe('Breakdown bars', () => {
  it('shows the share a bar stands for and collapses long lists', () => {
    const onSelect = vi.fn();
    renderWithProviders(<BreakdownBars total={200} unit="component" onSelect={onSelect} rows={Array.from({ length: 8 }, (_, i) => ({ key: `k${i}`, label: `Row ${i}`, count: i === 7 ? 1 : 50, applications: i === 0 ? 2 : undefined }))} />);
    expect(screen.queryByText('Row 7')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show all 8' }));
    fireEvent.click(screen.getByRole('button', { name: 'Row 7: 1 component' }));
    expect(onSelect).toHaveBeenCalledWith('k7');
    expect(screen.getByRole('button', { name: 'Row 7: 1 component' })).toHaveTextContent('<1%');
    expect(screen.getByRole('button', { name: 'Row 0: 50 components in 2 applications' })).toHaveTextContent('25%');
  });
});

describe('BOM reports', () => {
  it('shows every report in one section, in order, without a count switch', async () => {
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue(report([component()], apps));
    renderWithProviders(<BomReports items={[item('left-pad')]} onOpen={vi.fn()} />);
    await screen.findByRole('region', { name: 'PQC readiness' });
    const section = screen.getByRole('region', { name: 'BOM reports' });
    expect(within(section).getAllByRole('heading', { level: 5 }).map(heading => heading.textContent)).toEqual([
      'BOM types', 'Ecosystems', 'Licenses', 'Crypto asset types',
      'NIST and NSA coverage', 'PQC readiness', 'Library coverage', 'Quantum risk', 'What needs replacing',
      'Algorithm families', 'Keys by algorithm and size', 'Certificate expiry', 'Evidence gaps']);
    expect(screen.queryByRole('button', { name: 'Applications' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Declarations' })).not.toBeInTheDocument();
  });
  it('hands each row over to the list that holds what it counts', async () => {
    const vulnerable = component({ quantum_class: 'QUANTUM_VULNERABLE' });
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue(report([vulnerable, component()], apps));
    const onOpen = vi.fn();
    renderWithProviders(<BomReports items={[item('left-pad'), item('other', { ecosystem: null })]} onOpen={onOpen} />);
    fireEvent.click(await screen.findByRole('button', { name: 'Quantum risk, Quantum-vulnerable: 1 component in 1 application' }));
    expect(onOpen).toHaveBeenLastCalledWith({ kind: 'report', label: 'Quantum risk: Quantum-vulnerable', componentIds: [vulnerable.id] });
    fireEvent.click(screen.getByRole('button', { name: 'PQC readiness, No crypto evidence: 1 application' }));
    expect(onOpen).toHaveBeenLastCalledWith({ kind: 'applications', filter: 'readiness', key: 'NO_CRYPTO_EVIDENCE' });
    fireEvent.click(screen.getByRole('button', { name: 'Library coverage, Upgrade needed: 1 application' }));
    expect(onOpen).toHaveBeenLastCalledWith({ kind: 'applications', filter: 'library', key: 'UPGRADE_NEEDED' });
    fireEvent.click(screen.getByRole('button', { name: 'Ecosystems, other: 1 component in 1 application' }));
    expect(onOpen).toHaveBeenLastCalledWith({ kind: 'ecosystem', key: 'other' });
  });
  it('leaves out application counts and application-level cards inside one application', async () => {
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue(report([component()], [apps[0]]));
    renderWithProviders(<BomReports items={[item('left-pad')]} applicationId="app-1" onOpen={vi.fn()} />);
    expect(await screen.findByRole('button', { name: 'Algorithm families, Example algorithm: 1 component' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Licenses, MIT: 1 component' })).toBeInTheDocument();
    expect(screen.queryByText('PQC readiness')).not.toBeInTheDocument();
    expect(screen.queryByText('Library coverage')).not.toBeInTheDocument();
    expect(screen.queryByText('NIST and NSA coverage')).not.toBeInTheDocument();
    expect(api.getCbomFrameworkCoverage).not.toHaveBeenCalled();
  });
  it('shows both frameworks in one card, keeping alignment apart from evidence', async () => {
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue(report([], apps));
    const onOpen = vi.fn();
    renderWithProviders(<BomReports items={[item('left-pad')]} onOpen={onOpen} />);
    const nist = await screen.findByRole('group', { name: 'NIST alignment' });
    expect(within(nist).getByText('25%', { selector: 'dd' })).toBeInTheDocument();
    expect(within(nist).getByText('1 of 4 with enough evidence')).toBeInTheDocument();
    expect(within(nist).getByText('4 of 8 applications')).toBeInTheDocument();
    const nsa = screen.getByRole('group', { name: 'NSA alignment' });
    expect(within(nsa).getByText('—')).toBeInTheDocument();
    fireEvent.click(within(nist).getByRole('button', { name: 'NIST, Not aligned: 3 applications' }));
    expect(onOpen).toHaveBeenLastCalledWith({ kind: 'applications', filter: 'framework', key: 'NIST-IR-8547:NOT_ALIGNED' });
  });
  it('keeps the other reports when framework coverage cannot be loaded', async () => {
    vi.spyOn(api, 'getCryptoInventoryReports').mockResolvedValue(report([], apps));
    vi.spyOn(api, 'getCbomFrameworkCoverage').mockRejectedValue(new Error('down'));
    renderWithProviders(<BomReports items={[item('left-pad')]} onOpen={vi.fn()} />);
    expect(await screen.findByRole('button', { name: 'Retry framework coverage' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'PQC readiness' })).toBeInTheDocument();
  });
  it('keeps the other reports and offers a retry when the cryptography reports cannot be loaded', async () => {
    vi.spyOn(api, 'getCryptoInventoryReports').mockRejectedValue(new Error('down'));
    renderWithProviders(<BomReports items={[item('left-pad')]} onOpen={vi.fn()} />);
    expect(await screen.findByText('Cryptography reports could not be loaded.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry cryptography reports' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Licenses' })).toBeInTheDocument();
  });
});
