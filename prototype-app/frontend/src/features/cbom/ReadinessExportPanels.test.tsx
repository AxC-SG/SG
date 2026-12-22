import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError, type CbomFindingMigration } from '../../api/client';
import { CryptoMigrationBlock } from './CryptoMigrationBlock';
import { ApplicationPqcActions } from './readiness/ApplicationPqcActions';
import { PortfolioReadiness } from './readiness/PortfolioReadiness';

function renderWith(element: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><MemoryRouter>{element}</MemoryRouter></QueryClientProvider>);
}

const MIGRATION: CbomFindingMigration = {
  cbomFindingId: 'cf-1', ruleId: 'CBOM-QUANTUM-VULNERABLE', functionClass: 'KEY_ESTABLISHMENT', profileId: 'NIST-IR-8547',
  profileName: 'NIST IR 8547', dueDate: '2030-12-31', deprecateAfter: '2030-12-31', disallowAfter: '2035-12-31',
  recommendedReplacement: 'X25519MLKEM768 (hybrid), then ML-KEM-768', assetId: 'a-1', applicationState: 'QUANTUM_VULNERABLE',
  hndlExposed: true, libraryBlockers: ['OpenSSL 3.0.13 has no ML-KEM; upgrade to 3.5.0.'],
  campaigns: [{ id: 'c-1', name: 'PQC wave 1', status: 'ACTIVE' }],
};

describe('PortfolioReadiness', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows readiness per group with counts and links, regroups, and lists the burn-down', async () => {
    const portfolio = vi.spyOn(api, 'getCbomPortfolioReadiness').mockResolvedValue({
      groupBy: 'department',
      groups: [{ group: 'Finance', label: 'Finance', applications: 3, states: { QUANTUM_VULNERABLE: 2, PQC_READY: 1 }, hndlExposed: 1, averageConfidence: 70 }],
    });
    vi.spyOn(api, 'getCbomReadinessTrend').mockResolvedValue([
      { date: '2026-12-18', states: { QUANTUM_VULNERABLE: 3 }, hndlExposed: 1 },
      { date: '2026-12-19', states: { QUANTUM_VULNERABLE: 2, PQC_READY: 1 }, hndlExposed: 1 },
    ]);
    renderWith(<PortfolioReadiness />);

    const link = await screen.findByRole('link', { name: 'Finance' });
    expect(link).toHaveAttribute('href', '/inventory/bom-inventory?bomView=app-readiness&department=Finance');
    expect(screen.getByRole('img', { name: /Quantum-vulnerable 2/ })).toBeInTheDocument();
    expect(screen.getByText('70%')).toBeInTheDocument();
    const trend = screen.getByRole('table', { name: /daily snapshots/i });
    expect(within(trend).getAllByRole('row')).toHaveLength(3);

    fireEvent.change(screen.getByLabelText('Group readiness by'), { target: { value: 'ownerTeam' } });
    await waitFor(() => expect(portfolio).toHaveBeenLastCalledWith('ownerTeam'));
  });

  it('says when no snapshot exists yet', async () => {
    vi.spyOn(api, 'getCbomPortfolioReadiness').mockResolvedValue({ groupBy: 'department', groups: [] });
    vi.spyOn(api, 'getCbomReadinessTrend').mockResolvedValue([]);
    renderWith(<PortfolioReadiness />);
    expect(await screen.findByText('Daily readiness snapshots start after the first nightly run.')).toBeInTheDocument();
    expect(screen.getByText('No application readiness yet.')).toBeInTheDocument();
  });
});

describe('CryptoMigrationBlock', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows the profile dates, replacement, HNDL, library blockers and campaign', async () => {
    const get = vi.spyOn(api, 'getCbomFindingMigration').mockResolvedValue(MIGRATION);
    renderWith(<CryptoMigrationBlock cbomFindingId="cf-1" findingId="f-1" />);
    expect(await screen.findByText('X25519MLKEM768 (hybrid), then ML-KEM-768')).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith('cf-1', 'f-1');
    expect(screen.getByText('HNDL')).toBeInTheDocument();
    expect(screen.getByText('OpenSSL 3.0.13 has no ML-KEM; upgrade to 3.5.0.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'PQC wave 1' })).toHaveAttribute('href', '/vuln-repo/campaigns/c-1');
  });

  it('says when a rule has no deadline and the finding is in no campaign, and reports a failure', async () => {
    const get = vi.spyOn(api, 'getCbomFindingMigration').mockResolvedValue({
      ...MIGRATION, dueDate: null, hndlExposed: false, libraryBlockers: [], campaigns: [] });
    const view = renderWith(<CryptoMigrationBlock cbomFindingId="cf-2" findingId="f-2" />);
    expect(await screen.findByText('No profile deadline for this rule')).toBeInTheDocument();
    expect(screen.getByText('Not in a migration campaign')).toBeInTheDocument();
    view.unmount();
    get.mockRejectedValue(new ApiError('nope', 404, {}));
    renderWith(<CryptoMigrationBlock cbomFindingId="cf-3" findingId="f-3" />);
    expect(await screen.findByRole('alert')).toHaveTextContent('The migration plan could not be loaded.');
  });
});

describe('ApplicationPqcActions', () => {
  afterEach(() => vi.restoreAllMocks());

  it('downloads the merged CBOM and a report with its checksum, and reports errors', async () => {
    Object.assign(URL, { createObjectURL: vi.fn(() => 'blob:x'), revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    vi.spyOn(api, 'downloadCbomApplicationExport').mockResolvedValue({ filename: 'cbom-a-1.cdx.json', blob: new Blob(['{}']), checksum: null });
    const report = vi.spyOn(api, 'downloadCbomApplicationReport')
      .mockResolvedValueOnce({ filename: 'pqc.json', blob: new Blob(['{}']), checksum: 'sha256:abc' })
      .mockRejectedValueOnce(new Error('Report failed'));
    renderWith(<ApplicationPqcActions assetId="a-1" hasCbom />);

    fireEvent.click(screen.getByRole('button', { name: 'Export CBOM' }));
    expect(await screen.findByRole('status')).toHaveTextContent('Downloaded cbom-a-1.cdx.json.');
    fireEvent.click(screen.getByRole('button', { name: 'Readiness report (JSON)' }));
    expect(await screen.findByText('Downloaded pqc.json. Checksum sha256:abc.')).toBeInTheDocument();
    expect(report).toHaveBeenCalledWith('a-1', 'json');
    expect(click).toHaveBeenCalledTimes(2);
    fireEvent.click(screen.getByRole('button', { name: 'Readiness report (HTML)' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Report failed');
  });

  it('disables the CBOM export without a CBOM', () => {
    renderWith(<ApplicationPqcActions assetId="a-1" hasCbom={false} />);
    expect(screen.getByRole('button', { name: 'Export CBOM' })).toBeDisabled();
    expect(screen.getByText('Export needs at least one active CBOM.')).toBeInTheDocument();
  });
});
