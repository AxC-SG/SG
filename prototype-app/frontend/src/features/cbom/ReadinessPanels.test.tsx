import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  api, ApiError, type CbomApplicationDetail, type CbomApplicationReadiness, type CbomPolicyProfileSelection,
  type CbomReadinessSummary, type PqcPolicyProfile,
} from '../../api/client';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { ApplicationPqcTab } from './ApplicationPqcTab';
import { ApplicationReadinessPanel } from './ApplicationReadinessPanel';
import { readinessCsv } from './readiness/readinessCsv';
import { ReadinessBar } from './readiness/ReadinessParts';

const ADMIN: ActorContext = { creator: false, principal: 'admin@example.com', userId: 'admin-1', tenantId: 't-1', tenantName: 'Acme', roles: ['ROLE_TENANT_ADMIN'] };
const AUDITOR: ActorContext = { ...ADMIN, roles: ['ROLE_READ_ONLY_AUDITOR'] };

function renderAs(actor: ActorContext, element: React.ReactElement, route = '/') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[route]}>
        <ActorContextState.Provider value={actor}>{element}</ActorContextState.Provider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const NIST: PqcPolicyProfile = {
  id: 'NIST-IR-8547', name: 'NIST IR 8547', version: 1, citationUrl: null, description: null, deadlines: {},
  minimumClassicalBits: 2048, hndlSecrecyYears: 10, custom: false,
};
const SELECTION: CbomPolicyProfileSelection = {
  profiles: [NIST], profileId: NIST.id, profileVersion: 1, overrides: {}, maxEvidenceAgeDays: 90, effective: NIST, updatedBy: null, updatedAt: null,
};
const VULNERABLE: CbomApplicationReadiness = {
  assetId: 'a-1', name: 'Payments API', identifier: 'payments-api', type: 'APPLICATION', department: 'Finance', environment: 'production',
  criticality: 'HIGH', ownerTeamId: 'team-1', ownerTeamName: 'Payments', state: 'QUANTUM_VULNERABLE', noEvidenceReason: null,
  vulnerableKeyEstablishment: 2, vulnerableSignature: 1, weakAlgorithms: 0, hndlExposed: true, confidence: 72,
  nextDeadline: '2030-12-31', blockerCount: 2, libraryStatus: 'UPGRADE_NEEDED', computedAt: '2026-12-19T00:00:00Z',
};
const BLIND: CbomApplicationReadiness = {
  ...VULNERABLE, assetId: 'a-2', name: 'Ledger', identifier: '=cmd', state: 'NO_CRYPTO_EVIDENCE', noEvidenceReason: 'NO_CBOM',
  vulnerableKeyEstablishment: 0, vulnerableSignature: 0, hndlExposed: false, confidence: 0, nextDeadline: null, libraryStatus: 'NONE',
};
const SUMMARY: CbomReadinessSummary = {
  applications: 2, states: { QUANTUM_VULNERABLE: 1, NO_CRYPTO_EVIDENCE: 1, IN_TRANSITION: 0, PQC_READY: 0 }, hndlExposed: 1,
  nextDeadline: '2030-12-31', averageConfidence: 36, departments: [],
};
const DETAIL: CbomApplicationDetail = {
  application: VULNERABLE,
  functionCounts: { KEY_ESTABLISHMENT: { QUANTUM_VULNERABLE: 2 }, HASH_MAC: { QUANTUM_SAFE_SYMMETRIC: 3 } },
  blockers: [{ kind: 'VULNERABLE_KEY_ESTABLISHMENT', detail: '2 quantum-vulnerable key-establishment algorithms with no post-quantum alternative.' },
    { kind: 'LIBRARY_UPGRADE_NEEDED', detail: 'OpenSSL 3.0.13 has no ML-KEM; upgrade to 3.5.0.' }],
  libraries: [{ library: 'OpenSSL', version: '3.0.13', status: 'UPGRADE_NEEDED', reason: 'upgrade', readyVersion: '3.5.0', libraryKey: 'openssl' }],
  completeness: 100, freshnessDays: 120, coverage: 50, sourceBomIds: ['b-1'], newestCbomAt: '2026-08-21T00:00:00Z',
  profileId: 'NIST-IR-8547', profileVersion: 1, dataSecrecyYears: 15,
};

describe('ApplicationReadinessPanel', () => {
  afterEach(() => vi.restoreAllMocks());

  it('lists applications worst first with state text, filters through the URL and opens one', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplicationSummary').mockResolvedValue(SUMMARY);
    const list = vi.spyOn(api, 'getCbomApplications').mockResolvedValue({ items: [VULNERABLE, BLIND], nextCursor: 'next' });
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue(DETAIL);
    renderAs(ADMIN, <ApplicationReadinessPanel canChangeProfile />);

    const table = await screen.findByRole('table');
    expect(within(table).getByText('Quantum-vulnerable')).toBeInTheDocument();
    expect(within(table).getByText('HNDL')).toBeInTheDocument();
    expect(within(table).getByText('Request CBOM')).toBeInTheDocument();
    expect(screen.getByText('NIST IR 8547')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Change profile' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Load more' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Readiness'), { target: { value: 'QUANTUM_VULNERABLE' } });
    await waitFor(() => expect(list).toHaveBeenLastCalledWith(expect.objectContaining({ state: 'QUANTUM_VULNERABLE' }), null, 50));

    fireEvent.click(within(await screen.findByRole('table')).getByRole('button', { name: 'Payments API' }));
    expect(await screen.findByRole('heading', { name: 'By function' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Back to application readiness' }));
    expect(await screen.findByRole('table')).toBeInTheDocument();
  });

  it('hides the profile change for other roles and says when nothing matches', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplicationSummary').mockResolvedValue({ ...SUMMARY, applications: 0 });
    vi.spyOn(api, 'getCbomApplications').mockResolvedValue({ items: [], nextCursor: null });
    renderAs(AUDITOR, <ApplicationReadinessPanel canChangeProfile={false} />, '/?state=PQC_READY');
    expect(await screen.findByText(/No application matches/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Change profile' })).not.toBeInTheDocument();
    expect(screen.getByLabelText('Readiness')).toHaveValue('PQC_READY');
  });

  it('exports CSV with formula characters neutralised', () => {
    const csv = readinessCsv([VULNERABLE, BLIND]);
    expect(csv.split('\n')[0]).toContain('Readiness');
    expect(csv).toContain('Payments API,payments-api,HIGH,Payments,Quantum-vulnerable,72%,2,1,yes,UPGRADE_NEEDED,2030-12-31');
    expect(csv).toContain("'=cmd");
  });
});

describe('ApplicationPqcTab', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows a vulnerable application with blockers, replacements, libraries and stale evidence, and saves the data lifetime', async () => {
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue(DETAIL);
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    const put = vi.spyOn(api, 'putCbomApplicationDataSecrecy').mockResolvedValue({ ...DETAIL, dataSecrecyYears: 20 });
    renderAs(ADMIN, <ApplicationPqcTab assetId="a-1" />);

    expect(await screen.findByText('Quantum-vulnerable key establishment:', { exact: false })).toBeInTheDocument();
    expect(screen.getByText('X25519MLKEM768, then ML-KEM-768')).toBeInTheDocument();
    expect(screen.getByText('No change needed')).toBeInTheDocument();
    expect(screen.getByText('3.5.0')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('120 days old, beyond the 90-day evidence age');

    const years = screen.getByLabelText('Years the data must stay secret');
    expect(years).toHaveValue(15);
    fireEvent.change(years, { target: { value: '20' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(put).toHaveBeenCalledWith('a-1', 20));
  });

  it('shows a ready application without blockers and keeps the lifetime read-only for an auditor', async () => {
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue({
      ...DETAIL, application: { ...VULNERABLE, state: 'PQC_READY', hndlExposed: false, blockerCount: 0 },
      functionCounts: { KEY_ESTABLISHMENT: { PQC: 1 } }, blockers: [], libraries: [], freshnessDays: 3,
    });
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    renderAs(AUDITOR, <ApplicationPqcTab assetId="a-1" />);
    expect(await screen.findByText('PQC-ready')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Blockers' })).not.toBeInTheDocument();
    expect(screen.getByText('15 years')).toBeInTheDocument();
    expect(screen.queryByLabelText('Years the data must stay secret')).not.toBeInTheDocument();
  });

  it('explains missing evidence, and an application never assessed', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    const detail = vi.spyOn(api, 'getCbomApplication').mockResolvedValue({
      ...DETAIL, application: BLIND, functionCounts: {}, blockers: [], libraries: [], freshnessDays: null, sourceBomIds: [], newestCbomAt: null,
    });
    const view = renderAs(ADMIN, <ApplicationPqcTab assetId="a-2" />);
    expect(await screen.findByRole('heading', { name: 'No cryptographic evidence' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'By function' })).not.toBeInTheDocument();
    view.unmount();

    detail.mockRejectedValue(new ApiError('No readiness', 404, {}));
    renderAs(ADMIN, <ApplicationPqcTab assetId="a-3" />);
    expect(await screen.findByText(/has not been computed for this application yet/)).toBeInTheDocument();
  });
});

describe('ReadinessBar', () => {
  it('labels each state count for screen readers', () => {
    render(<ReadinessBar states={{ QUANTUM_VULNERABLE: 3, PQC_READY: 1 }} />);
    expect(screen.getByRole('img')).toHaveAccessibleName('Quantum-vulnerable 3, No crypto evidence 0, In transition 0, PQC-ready 1');
  });
});
