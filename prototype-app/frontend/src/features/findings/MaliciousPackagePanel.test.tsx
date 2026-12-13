import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { buildFinding } from '../../test/fixtures';
import { renderWithProviders } from '../../test/test-utils';
import { MaliciousPackagePanel } from './MaliciousPackagePanel';
import { REMOVED_PENDING_ROTATION } from './types';

const malicious = (overrides = {}) => buildFinding({
  id: 'finding-1', vulnerabilityId: 'MAL-2026-1234', packageName: 'litellm', packageVersion: '1.82.7',
  malicious: true, status: 'OPEN', ...overrides,
});

const ANALYST: ActorContext = {
  creator: false, principal: 'analyst@example.com', userId: 'analyst-1', tenantId: 'tenant-1', tenantName: 'Acme',
  roles: ['ROLE_SECURITY_ANALYST'],
};
const AUDITOR: ActorContext = { ...ANALYST, roles: ['ROLE_READ_ONLY_AUDITOR'] };

function renderAs(actor: ActorContext, finding = malicious(), onTicketCreated = vi.fn()) {
  renderWithProviders(
    <ActorContextState.Provider value={actor}>
      <MaliciousPackagePanel finding={finding} canAttest onClosed={vi.fn()} onTicketCreated={onTicketCreated} />
    </ActorContextState.Provider>,
  );
  return onTicketCreated;
}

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

  it('prompts for a ticket for the owner team and raises it through the routed dialog', async () => {
    vi.spyOn(api, 'previewTickets').mockResolvedValue({
      batches: [{ bucket: 'TEAM', teamId: 't1', teamName: 'AI Platform', assignmentGroup: 'SN-AI', routingSource: 'TEAM_MAPPING', findingIds: ['finding-1'] }],
      unroutable: [], excluded: [], tenantDefaultGroup: null, routingHash: 'hash-1', expiresAt: '2026-12-13T10:00:00Z',
    });
    const create = vi.spyOn(api, 'createFindingTicket').mockResolvedValue({} as never);
    const onTicketCreated = renderAs(ANALYST);

    expect(screen.getByText(/No ticket tracks this yet/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Create ticket' }));
    const dialog = await screen.findByRole('dialog');
    const submit = within(dialog).getByRole('button', { name: 'Create ticket' });
    await waitFor(() => expect(submit).toBeEnabled());
    fireEvent.click(submit);

    await waitFor(() => expect(create).toHaveBeenCalledWith('finding-1', expect.objectContaining({ routingHash: 'hash-1' })));
    await waitFor(() => expect(onTicketCreated).toHaveBeenCalled());
  });

  it('does not prompt once a ticket exists, or for members who cannot raise tickets', () => {
    renderAs(ANALYST, malicious({ incidentId: 'INC0041200' }));
    expect(screen.queryByText(/No ticket tracks this yet/)).not.toBeInTheDocument();
  });

  it('hides the ticket prompt and campaign action from read-only members', () => {
    renderAs(AUDITOR);
    expect(screen.queryByText(/No ticket tracks this yet/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Start campaign for MAL-2026-1234' })).not.toBeInTheDocument();
  });

  it('starts a campaign for every finding of the malicious ID after a preview', async () => {
    const preview = vi.spyOn(api, 'previewCampaign').mockResolvedValue({
      memberCount: 3, exceedsCreateBound: false, excluded: {}, teamsWithoutChannel: [],
      distribution: [{ bucket: 'TEAM', teamId: 't1', teamName: 'AI Platform', members: 3 }] as never,
    });
    const create = vi.spyOn(api, 'createCampaign').mockResolvedValue({} as never);
    renderAs(ANALYST);

    fireEvent.click(screen.getByRole('button', { name: 'Start campaign for MAL-2026-1234' }));
    expect(screen.getByLabelText('Campaign name')).toHaveValue('MAL-2026-1234 removal');
    fireEvent.click(screen.getByRole('button', { name: 'Preview campaign' }));
    expect(await screen.findByText('3 findings would join this campaign.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Launch' }));

    await waitFor(() => expect(create).toHaveBeenCalledWith({ name: 'MAL-2026-1234 removal', cveIds: ['MAL-2026-1234'] }));
    expect(preview).toHaveBeenCalledWith({ name: 'MAL-2026-1234 removal', cveIds: ['MAL-2026-1234'] });
    expect(await screen.findByText('Campaign “MAL-2026-1234 removal” launched for every finding of MAL-2026-1234.')).toBeInTheDocument();
  });
});
