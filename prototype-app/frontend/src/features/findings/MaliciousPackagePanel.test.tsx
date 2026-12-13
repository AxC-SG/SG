import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { buildFinding } from '../../test/fixtures';
import { renderWithProviders } from '../../test/test-utils';
import { MaliciousPackagePanel } from './MaliciousPackagePanel';
import { REMOVED_PENDING_ROTATION } from './types';

const malicious = (overrides = {}) => buildFinding({
  id: 'finding-1', vulnerabilityId: 'MAL-2026-1234', packageName: 'litellm', packageVersion: '1.82.7',
  malicious: true, status: 'OPEN', ...overrides,
});

describe('MaliciousPackagePanel', () => {
  afterEach(() => vi.restoreAllMocks());

  it('tells the owner to remove and rotate rather than upgrade while the package is present', () => {
    renderWithProviders(<MaliciousPackagePanel finding={malicious()} canAttest onClosed={vi.fn()} />);

    expect(screen.getByText('Remove, do not upgrade')).toBeInTheDocument();
    expect(screen.getByText(/Rotate every credential reachable/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Confirm rotation and close' })).not.toBeInTheDocument();
  });

  it('closes a removed package only after both confirmations', async () => {
    const closed = malicious({ status: 'RESOLVED', workflowSubstate: undefined });
    const attest = vi.spyOn(api, 'attestMaliciousRemoval').mockResolvedValue(closed);
    const onClosed = vi.fn();
    renderWithProviders(<MaliciousPackagePanel finding={malicious({ workflowSubstate: REMOVED_PENDING_ROTATION })} canAttest onClosed={onClosed} />);

    const submit = screen.getByRole('button', { name: 'Confirm rotation and close' });
    expect(submit).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/Credentials reachable/));
    expect(submit).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/Persistence/));
    fireEvent.change(screen.getByLabelText('Note (optional)'), { target: { value: ' Rotated the gateway keys ' } });
    fireEvent.click(submit);

    await waitFor(() => expect(onClosed).toHaveBeenCalledWith(closed));
    expect(attest).toHaveBeenCalledWith('finding-1', { credentialsRotated: true, persistenceChecked: true, note: 'Rotated the gateway keys' });
  });

  it('reports a refused close and keeps the form', async () => {
    vi.spyOn(api, 'attestMaliciousRemoval').mockRejectedValue(new Error('Only an open malicious finding whose package was removed can be closed this way'));
    renderWithProviders(<MaliciousPackagePanel finding={malicious({ workflowSubstate: REMOVED_PENDING_ROTATION })} canAttest onClosed={vi.fn()} />);

    fireEvent.click(screen.getByLabelText(/Credentials reachable/));
    fireEvent.click(screen.getByLabelText(/Persistence/));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm rotation and close' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Only an open malicious finding');
  });

  it('shows the pending state without the form to members who cannot close findings', () => {
    renderWithProviders(<MaliciousPackagePanel finding={malicious({ workflowSubstate: REMOVED_PENDING_ROTATION })} canAttest={false} onClosed={vi.fn()} />);

    expect(screen.getByRole('status')).toHaveTextContent('Confirm credential rotation');
    expect(screen.queryByRole('button', { name: 'Confirm rotation and close' })).not.toBeInTheDocument();
  });
});
