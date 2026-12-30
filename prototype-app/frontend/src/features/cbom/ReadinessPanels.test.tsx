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
  applications: 2, states: { CLASSICALLY_WEAK: 0, QUANTUM_VULNERABLE: 1, NO_CRYPTO_EVIDENCE: 1, IN_TRANSITION: 0, INSUFFICIENT_EVIDENCE: 0, PQC_READY: 0 }, hndlExposed: 1,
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

  it('shows classical weakness separately from quantum vulnerability', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue({ ...DETAIL, application: { ...VULNERABLE, state: 'CLASSICALLY_WEAK', weakAlgorithms: 1,
      vulnerableKeyEstablishment: 0, vulnerableSignature: 0 },
      functionCounts: { HASH_MAC: { CLASSICALLY_WEAK: 1 } },
      blockers: [{ kind: 'WEAK_ALGORITHM', detail: '1 classically weak algorithm to replace now.' }] });
    renderAs(ADMIN, <ApplicationPqcTab assetId="weak-app" />);
    expect(await screen.findByText('Classically weak', { exact: true })).toBeInTheDocument();
    expect(screen.queryByText('Quantum-vulnerable', { exact: true })).not.toBeInTheDocument();
    expect(screen.getByText('1 classically weak algorithm to replace now.')).toBeInTheDocument();
    expect(screen.getByText('0 quantum-vulnerable uses · 1 classically weak · 0 hybrid · 0 PQC')).toBeInTheDocument();
    expect(screen.queryByText(/classical public-key uses/)).not.toBeInTheDocument();
  });
  it('does not present hybrid halves as uses or pre-standard algorithms as finished', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue({ ...DETAIL,
      functionCounts: { KEY_ESTABLISHMENT: { NOT_COUNTED: 2 }, SIGNATURE: { PQC: 1 } },
      blockers: [{ kind: 'PRE_STANDARD_PQC', detail: '1 post-quantum asset from before the final NIST standards.' }] });
    renderAs(ADMIN, <ApplicationPqcTab assetId="hybrid-app" />);
    expect(await screen.findByText('Library offer or hybrid part 2')).toBeInTheDocument();
    expect(screen.getByText('0 quantum-vulnerable uses · 0 classically weak · 0 hybrid · 1 PQC')).toBeInTheDocument();
    expect(screen.getByText('No use found')).toBeInTheDocument();
    expect(screen.getByText('Check for pre-standard algorithms (see Blockers)')).toBeInTheDocument();
    expect(screen.queryByText('No change needed')).not.toBeInTheDocument();
  });
  it('names the blockers of the profile check in plain words', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue({ ...DETAIL, blockers: [
      { kind: 'ALGORITHM_NOT_ACCEPTED', detail: 'X-Wing: not accepted by the NIST profile.' },
      { kind: 'ALGORITHM_ELIGIBILITY_UNKNOWN', detail: 'ML-KEM: no parameter set.' },
      { kind: 'CONFLICTING_ALGORITHM_EVIDENCE', detail: 'RSA-2048: the OID contradicts the name.' }] });
    renderAs(ADMIN, <ApplicationPqcTab assetId="profile-app" />);
    expect(await screen.findByText('Algorithm not accepted by the profile:')).toBeInTheDocument();
    expect(screen.getByText('Not enough detail to check the profile:')).toBeInTheDocument();
    expect(screen.getByText('Contradicting algorithm evidence:')).toBeInTheDocument();
  });
  const NOT_CAPTURED: CbomApplicationDetail = { ...DETAIL,
    blockers: [{ kind: 'PROTOCOL_DETAILS_NOT_CAPTURED', detail: 'Gateway: re-read the original file.' }] };
  const readFile = (file: File) => fireEvent.change(screen.getByLabelText('Original CBOM file'), { target: { files: [file] } });

  it('re-reads the original file when protocol details were not kept', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplication').mockResolvedValueOnce(NOT_CAPTURED).mockResolvedValue({ ...DETAIL, blockers: [] });
    const reread = vi.spyOn(api, 'rereadCbom').mockResolvedValue({ bomId: 'b-1', outcome: 'REREAD', componentCount: 3, extractorVersion: 2 });
    renderAs(ADMIN, <ApplicationPqcTab assetId="a-1" />);
    expect(await screen.findByText('Protocol details not captured:')).toBeInTheDocument();
    const file = new File(['{}'], 'cbom.json');
    readFile(file);
    await waitFor(() => expect(reread).toHaveBeenCalledWith('a-1', file));
    expect(await screen.findByText('The file was read again and readiness was updated.')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByLabelText('Original CBOM file')).not.toBeInTheDocument());
  });

  it('says why a different file was refused and offers no re-read to an auditor', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue(NOT_CAPTURED);
    vi.spyOn(api, 'rereadCbom').mockRejectedValue(new Error('This file is not the original.'));
    const view = renderAs(ADMIN, <ApplicationPqcTab assetId="a-1" />);
    await screen.findByLabelText('Original CBOM file');
    readFile(new File(['x'], 'other.json'));
    expect(await screen.findByRole('alert')).toHaveTextContent('This file is not the original.');
    view.unmount();
    renderAs(AUDITOR, <ApplicationPqcTab assetId="a-1" />);
    expect(await screen.findByText('Protocol details not captured:')).toBeInTheDocument();
    expect(screen.queryByLabelText('Original CBOM file')).not.toBeInTheDocument();
  });

  it('rates key exchange and signatures of a library separately', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue({ ...DETAIL,
      blockers: [{ kind: 'LIBRARY_FUNCTION_NOT_SUPPORTED', detail: 'No library signs.' }],
      libraries: [{ library: 'AWS-LC', version: '1.36.0', status: 'UPGRADE_NEEDED', reason: 'r', readyVersion: '1.40.0', libraryKey: 'aws-lc',
        keyEstablishment: { status: 'OK', reason: 'AWS-LC 1.36.0 supports ML-KEM.', readyVersion: '1.35.0' },
        signature: { status: 'UPGRADE_NEEDED', reason: 'Upgrade AWS-LC to 1.40.0.', readyVersion: '1.40.0' }, usedFor: ['SIGNATURE'] }] });
    renderAs(ADMIN, <ApplicationPqcTab assetId="a-1" />);
    expect(await screen.findByText('Key exchange: AWS-LC 1.36.0 supports ML-KEM.')).toBeInTheDocument();
    expect(screen.getByText('Signatures (used here): Upgrade AWS-LC to 1.40.0.')).toBeInTheDocument();
    expect(screen.getByText('Library support not confirmed for a use:')).toBeInTheDocument();
  });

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

  it('shows incomplete classifications as insufficient evidence with a blocker and function details', async () => {
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue({
      ...DETAIL, application: { ...VULNERABLE, state: 'INSUFFICIENT_EVIDENCE', confidence: 60, blockerCount: 1 },
      completeness: 20, freshnessDays: 8, coverage: 100,
      functionCounts: { KEY_ESTABLISHMENT: { UNKNOWN: 2 }, OTHER: { UNKNOWN: 2 }, HASH_MAC: { QUANTUM_SAFE_SYMMETRIC: 1 } },
      blockers: [{ kind: 'UNKNOWN_CRYPTO_CLASSIFICATIONS', detail: '4 of 5 cryptographic assets have unknown classifications; readiness cannot be confirmed.' }],
      libraries: [],
    });
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    renderAs(AUDITOR, <ApplicationPqcTab assetId="a-1" />);
    expect(await screen.findByText('Insufficient evidence')).toBeInTheDocument();
    expect(screen.queryByText('PQC-ready')).not.toBeInTheDocument();
    expect(screen.getByText('Unknown crypto classifications:', { exact: false }).closest('li')).toHaveTextContent('4 of 5');
    expect(screen.getByRole('heading', { name: 'By function' })).toBeInTheDocument();
    expect(screen.getByText('Completeness 20% · Fresh (8 d) · Coverage 100%', { exact: true })).toBeInTheDocument();
    expect(screen.getAllByText('Classification required')).toHaveLength(2);
  });

  it('shows unassessed crypto libraries and why readiness cannot be confirmed', async () => {
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue({
      ...DETAIL, application: { ...VULNERABLE, state: 'INSUFFICIENT_EVIDENCE', libraryStatus: 'UNKNOWN' },
      completeness: 50, libraries: [{ library: 'Crypto library', version: '1.2.3', status: 'UNKNOWN',
        reason: 'No catalog assessment is available.', readyVersion: null, libraryKey: null }],
      blockers: [{ kind: 'UNASSESSED_CRYPTO_LIBRARY', detail: 'Crypto library: No catalog assessment is available.' }],
    });
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    renderAs(AUDITOR, <ApplicationPqcTab assetId="a-1" />);
    expect(await screen.findByText('Insufficient evidence')).toBeVisible();
    expect(screen.getByText('Unassessed cryptographic library:', { exact: false })).toBeVisible();
    expect(screen.getByText('Crypto library')).toBeVisible();
    expect(screen.getByText(/Library assessment incomplete/)).toBeVisible();
    expect(screen.queryByText('PQC-ready', { exact: true })).not.toBeInTheDocument();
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
    render(<ReadinessBar states={{ QUANTUM_VULNERABLE: 3, CLASSICALLY_WEAK: 1, INSUFFICIENT_EVIDENCE: 2, PQC_READY: 1 }} />);
    expect(screen.getByRole('img')).toHaveAccessibleName('Quantum-vulnerable 3, Classically weak 1, No crypto evidence 0, Insufficient evidence 2, In transition 0, PQC-ready 1');
  });
});


describe('source-reviewed library usage', () => {
  afterEach(() => vi.restoreAllMocks());
  it('shows reviewed usage and source citations without claiming PQC support', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'getCbomApplication').mockResolvedValue({ ...DETAIL, libraries: [{
      library: 'JWS', version: '0.2.6', status: 'USAGE_ASSESSED', libraryKey: 'npm-jws', readyVersion: null,
      reason: 'Classical public-key usage assessed; migration remains required. Sources: lib/insecurity.ts:54',
    }] });
    renderAs(ADMIN, <ApplicationPqcTab assetId="a-1" />);
    const label = await screen.findByText('Source usage assessed');
    const row = label.closest('tr')!;
    expect(within(row).getByText(/Sources: lib\/insecurity.ts:54/)).toBeVisible();
    expect(within(row).queryByText('PQC-capable libraries')).not.toBeInTheDocument();
    expect(screen.getByText('Quantum-vulnerable')).toBeInTheDocument();
  });
});
