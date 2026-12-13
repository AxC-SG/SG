import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../../test/test-utils';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { PackageIntelligencePanel, Evidence } from './PackageIntelligencePanel';
import { packageIntelligence, type PackageEvidence } from './api';
vi.mock('./api', () => ({ packageIntelligence: { read: vi.fn(), refresh: vi.fn(), policy: vi.fn(), savePolicy: vi.fn() } }));
const actor = { tenantId: 'tenant-a', roles: ['SECURITY_ANALYST'] } as ActorContext;
const row: PackageEvidence = { componentId: 'one', purl: 'pkg:npm/example@1', state: 'PENDING', reason: 'Package evidence has not been requested', snapshotId: null, checkedAt: null, evidence: {} };
function open() { const details = screen.getByText('Package intelligence').closest('details')!; details.open = true; fireEvent(details, new Event('toggle')); }
afterEach(() => vi.resetAllMocks());
describe('Package intelligence', () => {
  it('loads lazily and permits a first refresh when evidence is not requested', async () => {
    vi.mocked(packageIntelligence.read).mockResolvedValue([row]);vi.mocked(packageIntelligence.refresh).mockResolvedValue({});
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageIntelligencePanel subjectId="one" /></ActorContextState.Provider>);
    expect(packageIntelligence.read).not.toHaveBeenCalled();open();
    expect(await screen.findByText('Package evidence has not been requested')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh package evidence' }));
    await waitFor(() => expect(packageIntelligence.refresh).toHaveBeenCalledWith('components', 'one'));
    expect(await screen.findByText(/Refresh request processed/)).toBeInTheDocument();
  });
  it('uses the same tenant-scoped evidence workflow for infra identities', async () => {
    vi.mocked(packageIntelligence.read).mockResolvedValue([]);
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageIntelligencePanel subjectId="software" kind="software" /></ActorContextState.Provider>);open();
    expect(await screen.findByText(/No active software package mappings/)).toBeInTheDocument();
    expect(packageIntelligence.read).toHaveBeenCalledWith('software', 'software');
  });
  it('distinguishes unavailable provenance and candidate upgrades from verified safety', () => {
    renderWithProviders(<Evidence row={{ ...row, state: 'PARTIAL', snapshotId: 'snapshot', evidence: { version: { licenses: ['MIT'] }, upgradeCandidates: [{ versionKey: { system: 'NPM', name: 'example', version: '2' } }], warnings: ['GRAPH_UNAVAILABLE'] } }} />);
    expect(screen.getByText(/evidence gap, not a failed verification/)).toBeInTheDocument();
    expect(screen.getByText(/require advisory, dependency and compatibility validation/)).toBeInTheDocument();
    expect(screen.getByText(/None returned; this is not proof of safety/)).toBeInTheDocument();
    expect(screen.getByText('example@2')).toBeInTheDocument();
  });
  it('shows provider errors without clearing tenant context', async () => {
    vi.mocked(packageIntelligence.read).mockRejectedValue(new Error('offline'));
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageIntelligencePanel subjectId="one" /></ActorContextState.Provider>);open();
    expect(await screen.findByRole('alert')).toHaveTextContent('Package evidence is unavailable');
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});
