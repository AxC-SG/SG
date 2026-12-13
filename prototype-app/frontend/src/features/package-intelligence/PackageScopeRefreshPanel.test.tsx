import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '../../test/test-utils';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { PackageScopeRefreshPanel } from './PackageScopeRefreshPanel';
import { packageRefresh } from './api';
vi.mock('./api', () => ({ packageRefresh: { start: vi.fn(), read: vi.fn(), cancel: vi.fn() } }));
const actor = { tenantId: 'tenant-a', roles: ['SECURITY_ANALYST'] } as ActorContext;
afterEach(() => vi.resetAllMocks());
function open() { const details = screen.getByText('Refresh package intelligence').closest('details')!; details.open = true; fireEvent(details, new Event('toggle')); }
describe('Scoped package refresh', () => {
  it('submits a scoped request and labels submission separately from evaluation', async () => {
    vi.mocked(packageRefresh.start).mockResolvedValue({ id: 'job', state: 'QUEUED', total: 759, processed: 0, skipped: 0, failed: 0, message: '' });
    vi.mocked(packageRefresh.read).mockResolvedValue({ id: 'job', state: 'SUBMITTED', total: 759, processed: 759, skipped: 20, failed: 0, message: 'Submitted requests are separate from provider retrieval and vulnerability evaluation' });
    renderWithProviders(<ActorContextState.Provider value={actor}><PackageScopeRefreshPanel kind="application" targetId="app" /></ActorContextState.Provider>);open();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh eligible packages' }));
    await waitFor(() => expect(packageRefresh.start).toHaveBeenCalledWith('application', 'app'));
    expect(await screen.findByText(/759\/759 requests processed/)).toBeInTheDocument();
    expect(screen.getByText(/Submitted requests are separate/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel remaining submissions' })).not.toBeInTheDocument();
  });
  it('keeps unauthorized refresh controls disabled', () => {
    renderWithProviders(<PackageScopeRefreshPanel kind="host" targetId="host" />);open();
    expect(screen.getByRole('button', { name: 'Refresh eligible packages' })).toBeDisabled();
    expect(packageRefresh.start).not.toHaveBeenCalled();
  });
});
