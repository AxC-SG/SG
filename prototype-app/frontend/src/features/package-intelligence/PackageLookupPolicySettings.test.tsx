import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../../test/test-utils';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { packageIntelligence } from './api';
import { PackageLookupPolicySettings } from './PackageLookupPolicySettings';
const actor = { tenantId: 'tenant-a', roles: ['TENANT_ADMIN'] } as ActorContext;
afterEach(() => vi.restoreAllMocks());
describe('Tenant package lookup settings', () => {
  it('loads and saves the tenant policy through the existing API', async () => {
    vi.spyOn(packageIntelligence, 'policy').mockResolvedValue({ enabled: true, revision: 2, publicPurlPrefixes: ['pkg:npm/react@'] });
    const save = vi.spyOn(packageIntelligence, 'savePolicy').mockResolvedValue({ enabled: true, revision: 3, publicPurlPrefixes: ['pkg:npm/lodash@'] });
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageLookupPolicySettings /></ActorContextState.Provider>);
    const input = await screen.findByLabelText('Manually approved public packages');
    fireEvent.change(input, { target: { value: 'pkg:npm/lodash@' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save lookup policy' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith({ enabled: true, revision: 2, publicPurlPrefixes: ['pkg:npm/lodash@'] }));
    expect(await screen.findByRole('status')).toHaveTextContent('Lookup policy saved.');
  });
  it('enables automatic provenance classification with namespace exclusions and no package approvals', async () => {
    const policy = { enabled: true, revision: 1, publicPurlPrefixes: [], automaticPublic: false, excludedPurlPrefixes: [] };
    vi.spyOn(packageIntelligence, 'policy').mockResolvedValue(policy);
    const save = vi.spyOn(packageIntelligence, 'savePolicy').mockResolvedValue({ ...policy, revision: 2, automaticPublic: true, excludedPurlPrefixes: ['pkg:npm/%40company/'] });
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageLookupPolicySettings /></ActorContextState.Provider>);
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Automatically identify eligible public packages' }));
    fireEvent.change(screen.getByLabelText('Excluded packages'), { target: { value: 'pkg:npm/%40company/' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save lookup policy' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith({ ...policy, automaticPublic: true, excludedPurlPrefixes: ['pkg:npm/%40company/'] }));
  });
  it('does not fetch or show policy controls to non-administrators', () => {
    const read = vi.spyOn(packageIntelligence, 'policy');
    renderWithProviders(<ActorContextState.Provider value={{ ...actor, roles: ['SECURITY_ANALYST'] }}><PackageLookupPolicySettings /></ActorContextState.Provider>);
    expect(read).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Save lookup policy' })).not.toBeInTheDocument();
  });
});
