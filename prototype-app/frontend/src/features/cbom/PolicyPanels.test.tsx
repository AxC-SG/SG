import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError, type CbomPolicyProfileSelection, type CryptoLibraryOverrides, type PqcPolicyProfile } from '../../api/client';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { LibraryOverridesPanel } from './LibraryOverridesPanel';
import { PolicyProfilePanel } from './PolicyProfilePanel';

const ADMIN: ActorContext = { creator: false, principal: 'admin@example.com', userId: 'admin-1', tenantId: 't-1', tenantName: 'Acme', roles: ['ROLE_TENANT_ADMIN'] };
const ANALYST: ActorContext = { ...ADMIN, roles: ['ROLE_SECURITY_ANALYST'] };

function renderAs(actor: ActorContext, element: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><ActorContextState.Provider value={actor}>{element}</ActorContextState.Provider></QueryClientProvider>);
}

const NIST: PqcPolicyProfile = {
  id: 'NIST-IR-8547', name: 'NIST IR 8547', version: 1, citationUrl: 'https://csrc.nist.gov/pubs/ir/8547/ipd', description: null,
  deadlines: { KEY_ESTABLISHMENT: { deprecateAfter: '2030-12-31', disallowAfter: '2035-12-31' },
    SIGNATURE: { deprecateAfter: '2030-12-31', disallowAfter: '2035-12-31' } },
  minimumClassicalBits: 2048, hndlSecrecyYears: 10, custom: false,
};
const CNSA: PqcPolicyProfile = { ...NIST, id: 'CNSA-2.0', name: 'NSA CNSA 2.0', minimumClassicalBits: 3072 };
const SELECTION: CbomPolicyProfileSelection = {
  profiles: [NIST, CNSA], profileId: 'NIST-IR-8547', profileVersion: 1, overrides: {}, maxEvidenceAgeDays: 90, effective: NIST, updatedBy: null, updatedAt: null,
};

describe('PolicyProfilePanel', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows the profile deadlines and lets an admin save a stricter override', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    const put = vi.spyOn(api, 'putCbomPolicyProfile').mockResolvedValue({ ...SELECTION, reevaluatedCboms: 3 });
    renderAs(ADMIN, <PolicyProfilePanel />);

    expect(await screen.findByRole('link', { name: 'Source: NIST IR 8547' })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Key establishment deprecation override'), { target: { value: '2029-06-30' } });
    fireEvent.change(screen.getByLabelText('Minimum classical key size'), { target: { value: '3072' } });
    fireEvent.change(screen.getByLabelText('Maximum evidence age'), { target: { value: '60' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save profile' }));

    await waitFor(() => expect(put).toHaveBeenCalledWith({ profileId: 'NIST-IR-8547', overrides: {
      deadlines: { KEY_ESTABLISHMENT: { deprecateAfter: '2029-06-30', disallowAfter: null } }, minimumClassicalBits: 3072 },
      maxEvidenceAgeDays: 60 }));
    expect(await screen.findByRole('status')).toHaveTextContent('3 active CBOMs were re-evaluated');
  });

  it('lists every problem when the server rejects a loosening override', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    vi.spyOn(api, 'putCbomPolicyProfile').mockRejectedValue(new ApiError('Overrides rejected', 400, {
      code: 'PROFILE_OVERRIDE_REJECTED', problems: ['KEY_ESTABLISHMENT: later date.', 'Minimum key size is below the profile.'] }));
    renderAs(ADMIN, <PolicyProfilePanel />);
    fireEvent.change(await screen.findByLabelText('Policy profile'), { target: { value: 'CNSA-2.0' } });
    expect(screen.getByText('Minimum classical key size (profile 3072 bits)')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save profile' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Minimum key size is below the profile.');
  });

  it('is read-only for non-admins', async () => {
    vi.spyOn(api, 'getCbomPolicyProfile').mockResolvedValue(SELECTION);
    renderAs(ANALYST, <PolicyProfilePanel />);
    expect(await screen.findByText('Only a tenant administrator can change the profile.')).toBeInTheDocument();
    expect(screen.getByLabelText('Policy profile')).toBeDisabled();
  });
});

const OVERRIDES: CryptoLibraryOverrides = {
  catalog: [
    { libraryKey: 'openssl', displayName: 'OpenSSL', purlType: 'generic', purlName: 'openssl', cpeVendor: 'openssl', cpeProduct: 'openssl',
      versionScheme: 'SEMVER', mlKemMinVersion: '3.5.0', mlDsaMinVersion: '3.5.0', slhDsaMinVersion: '3.5.0', hybridTlsMinVersion: '3.5.0',
      pqcSupported: true, sourceUrl: 'https://openssl-library.org/news/openssl-3.5-notes/', reviewedAt: '2026-12-20', catalogVersion: 1, note: null },
    { libraryKey: 'libsodium', displayName: 'libsodium', purlType: 'generic', purlName: 'libsodium', cpeVendor: null, cpeProduct: 'libsodium',
      versionScheme: 'SEMVER', mlKemMinVersion: null, mlDsaMinVersion: null, slhDsaMinVersion: null, hybridTlsMinVersion: null,
      pqcSupported: false, sourceUrl: 'https://doc.libsodium.org/', reviewedAt: '2026-12-20', catalogVersion: 1, note: null },
  ],
  overrides: [{ purlName: 'org.example/fork', status: 'PQC_READY', note: 'patched' }],
};

describe('LibraryOverridesPanel', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows context-required catalog entries without claiming PQC support or a required upgrade', async () => {
    const context = { ...OVERRIDES.catalog[1], libraryKey: 'crypto-js', displayName: 'CryptoJS', purlType: 'npm',
      purlName: 'crypto-js', assessmentScope: 'CONTEXT_REQUIRED' as const, note: 'Symmetric and hash utilities.' };
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue({ catalog: [context], overrides: [] });
    renderAs(ADMIN, <LibraryOverridesPanel />);
    expect(await screen.findByRole('link', { name: 'CryptoJS' })).toBeInTheDocument();
    expect(screen.getAllByText('Usage evidence required')).toHaveLength(4);
    expect(screen.queryByText('No support')).not.toBeInTheDocument();
    expect(screen.queryByText('Supported (unversioned)')).not.toBeInTheDocument();
  });

  it('shows key exchange, signatures and build conditions separately', async () => {
    const entry = { ...OVERRIDES.catalog[0], libraryKey: 'lib', displayName: 'Lib', mlKemMinVersion: '1.2', mlDsaMinVersion: null, slhDsaMinVersion: null,
      hybridTlsMinVersion: null, pqcSupported: true, capabilities: { keyEstablishment: 'SUPPORTED' as const, signature: 'UNKNOWN' as const,
        parameterSets: 'ML-KEM-768', condition: 'Needs the provider', conditionStatus: 'UNKNOWN' as const, conditionEvidence: null } };
    const none = { ...entry, libraryKey: 'none', displayName: 'None', purlName: 'none',
      capabilities: { ...entry.capabilities, signature: 'UNSUPPORTED' as const, parameterSets: null, condition: null, conditionStatus: 'NOT_APPLICABLE' as const } };
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue({ catalog: [entry, none], overrides: [] });
    renderAs(ADMIN, <LibraryOverridesPanel />);
    expect(await screen.findByText('Limited to ML-KEM-768. Not checked: Needs the provider.')).toBeInTheDocument();
    expect(screen.getAllByText('1.2+')).toHaveLength(2);
    expect(screen.getAllByText('Not known')).toHaveLength(2);
    expect(screen.getAllByText('No support')).toHaveLength(2);
  });

  it('shows the catalog and saves the edited overrides', async () => {
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    const put = vi.spyOn(api, 'putCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    renderAs(ADMIN, <LibraryOverridesPanel />);

    expect(await screen.findByRole('link', { name: 'OpenSSL' })).toBeInTheDocument();
    expect(screen.getAllByText('3.5.0+')).toHaveLength(4);
    expect(screen.getAllByText('No support')).toHaveLength(4);
    fireEvent.click(screen.getByRole('button', { name: 'Add override' }));
    fireEvent.change(screen.getByLabelText('Override 2 package'), { target: { value: ' Org.Example/Legacy ' } });
    fireEvent.change(screen.getByLabelText('Override 2 status'), { target: { value: 'UPGRADE_NEEDED' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save overrides' }));

    await waitFor(() => expect(put).toHaveBeenCalledWith([
      { purlName: 'org.example/fork', status: 'PQC_READY', note: 'patched', mlKemMinVersion: null, mlDsaMinVersion: null,
        slhDsaMinVersion: null, hybridTlsMinVersion: null, evidence: null },
      { purlName: 'Org.Example/Legacy', status: 'UPGRADE_NEEDED', note: null, mlKemMinVersion: null, mlDsaMinVersion: null,
        slhDsaMinVersion: null, hybridTlsMinVersion: null, evidence: null },
    ]));
  });

  it('searches the catalog and shows review days without a time', async () => {
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    renderAs(ADMIN, <LibraryOverridesPanel />);
    fireEvent.change(await screen.findByLabelText('Search libraries'), { target: { value: 'sodium' } });
    expect(screen.queryByRole('link', { name: 'OpenSSL' })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'libsodium' }).closest('tr')).toHaveTextContent(new Date('2026-12-20T12:00:00Z')
      .toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' }));
    fireEvent.change(screen.getByLabelText('Search libraries'), { target: { value: 'nothing' } });
    expect(screen.getByText('No libraries match the search.')).toBeInTheDocument();
  });

  it('starts an override from a catalog library and saves the tenant minimum versions', async () => {
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue({ ...OVERRIDES, overrides: [] });
    const put = vi.spyOn(api, 'putCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    renderAs(ADMIN, <LibraryOverridesPanel />);

    fireEvent.click(await screen.findByRole('button', { name: 'Override OpenSSL' }));
    expect(screen.getByLabelText('Override 1 package')).toHaveValue('openssl');
    expect(screen.getByLabelText('Override 1 ML-KEM from')).toHaveValue('3.5.0');
    expect(screen.getByText(/Catalog: OpenSSL/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Override OpenSSL' }));
    expect(screen.queryByLabelText('Override 2 package')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Override 1 ML-KEM from'), { target: { value: '3.6.0' } });
    fireEvent.change(screen.getByLabelText('Override 1 ML-DSA from'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save overrides' }));
    await waitFor(() => expect(put).toHaveBeenCalledWith([
      { purlName: 'openssl', status: 'PQC_READY', note: null, mlKemMinVersion: '3.6.0', mlDsaMinVersion: null,
        slhDsaMinVersion: '3.5.0', hybridTlsMinVersion: '3.5.0', evidence: null },
    ]));
  });

  it('labels a PQC-ready override without evidence and saves the evidence once it is complete', async () => {
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    const put = vi.spyOn(api, 'putCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    renderAs(ADMIN, <LibraryOverridesPanel />);
    const warning = await screen.findByText('Marked by you; not independently verified.');
    expect(warning.parentElement).toHaveTextContent('Missing: a first supporting version, an https source');

    fireEvent.change(screen.getByLabelText('Override 1 ML-KEM from'), { target: { value: '2.1' } });
    fireEvent.change(screen.getByLabelText('Override 1 source'), { target: { value: 'https://example.org/fork' } });
    fireEvent.change(screen.getByLabelText('Override 1 algorithms and operations'), { target: { value: 'ML-KEM-768 key exchange' } });
    fireEvent.change(screen.getByLabelText('Override 1 review date'), { target: { value: '2026-12-20' } });
    fireEvent.change(screen.getByLabelText('Override 1 condition status'), { target: { value: 'NOT_MET' } });
    expect(screen.getByText('Marked by you; not independently verified.')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Override 1 condition status'), { target: { value: 'MET' } });
    expect(screen.getByText('Marked by you; not independently verified.').parentElement).toHaveTextContent('Missing: the build condition that is met.');
    fireEvent.change(screen.getByLabelText('Override 1 condition'), { target: { value: 'built with liboqs' } });
    expect(screen.queryByText('Marked by you; not independently verified.')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Save overrides' }));
    await waitFor(() => expect(put).toHaveBeenCalledWith([expect.objectContaining({ purlName: 'org.example/fork', mlKemMinVersion: '2.1',
      evidence: { sourceUrl: 'https://example.org/fork', scope: 'ML-KEM-768 key exchange', reviewedAt: '2026-12-20',
        condition: 'built with liboqs', conditionStatus: 'MET' } })]));
  });

  it('hides version fields unless the override is PQC-ready, and has no Override buttons for non-admins', async () => {
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    renderAs(ADMIN, <LibraryOverridesPanel />);
    expect(await screen.findByLabelText('Override 1 ML-KEM from')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Override 1 status'), { target: { value: 'NOT_CRYPTO' } });
    expect(screen.queryByLabelText('Override 1 ML-KEM from')).not.toBeInTheDocument();
  });

  it('lets an admin remove an override and reports a failed save', async () => {
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    vi.spyOn(api, 'putCryptoLibraryOverrides').mockRejectedValue(new Error('Package org.example/fork is overridden twice.'));
    renderAs(ADMIN, <LibraryOverridesPanel />);
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    expect(screen.getByText('No overrides.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save overrides' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('overridden twice');
  });

  it('is read-only for non-admins', async () => {
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockResolvedValue(OVERRIDES);
    renderAs(ANALYST, <LibraryOverridesPanel />);
    expect(await screen.findByText('Only a tenant administrator can change overrides.')).toBeInTheDocument();
    expect(screen.getByLabelText('Override 1 package')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Override OpenSSL' })).not.toBeInTheDocument();
  });
});
