import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ManualAssignmentDialog } from './ManualAssignmentDialog';
import type { OccurrenceAssignmentPreview } from './occurrenceTypes';
import type { OwnershipTeam } from './types';

afterEach(() => vi.restoreAllMocks());

const team: OwnershipTeam = { id: 'team-1', name: 'Payments', parentTeamId: null, ticketAssignmentGroup: null, status: 'ACTIVE', version: 1 };
const preview = (o: Partial<OccurrenceAssignmentPreview> = {}): OccurrenceAssignmentPreview => ({
  subjectId: 's', currentTeamId: null, currentStatus: 'UNOWNED', directFindings: 1, wouldChange: true, blockedByDirectClaim: false,
  conflict: false, alreadyEffective: false, affectedFindings: 3, ...o,
});

function open(onAssigned = vi.fn(), onClose = vi.fn()) {
  renderWithProviders(<ManualAssignmentDialog subjectType="APPLICATION" subjectId="asset-1" open onClose={onClose} onAssigned={onAssigned} />);
  return { onAssigned, onClose };
}

describe('ManualAssignmentDialog', () => {
  it('dialogRequiresReasonAndShowsImpactBeforeConfirm', async () => {
    vi.spyOn(api, 'listOwnershipTeams').mockResolvedValue([team]);
    const previewSpy = vi.spyOn(api, 'previewSubjectManualAssignment').mockResolvedValue(preview());
    const create = vi.spyOn(api, 'createSubjectManualAssignment').mockResolvedValue(preview());
    const { onAssigned, onClose } = open();
    const dialog = await screen.findByRole('dialog', { name: 'Assign owner' });
    await within(dialog).findByRole('option', { name: 'Payments' });
    fireEvent.change(within(dialog).getByLabelText('Owner team'), { target: { value: 'team-1' } });
    expect(within(dialog).getByRole('button', { name: 'Preview' })).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText('Reason (required)'), { target: { value: '   ' } });
    expect(within(dialog).getByRole('button', { name: 'Preview' })).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText('Reason (required)'), { target: { value: 'Agreed with the platform lead' } });
    expect(within(dialog).getByRole('button', { name: 'Confirm assignment' })).toBeDisabled();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    expect(await within(dialog).findByText(/3 findings on this item would be affected/)).toBeInTheDocument();
    expect(previewSpy).toHaveBeenCalledWith('APPLICATION', 'asset-1', 'team-1');
    expect(create).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm assignment' }));
    await waitFor(() => expect(create).toHaveBeenCalledWith('APPLICATION', 'asset-1',
      { teamId: 'team-1', reason: 'Agreed with the platform lead', expiresAt: null }, expect.any(String)));
    await waitFor(() => expect(onAssigned).toHaveBeenCalled());
    expect(onClose).toHaveBeenCalled();
  });

  it('asks for a new preview when the team changes and blocks a no-op assignment', async () => {
    vi.spyOn(api, 'listOwnershipTeams').mockResolvedValue([team, { ...team, id: 'team-2', name: 'Risk' }]);
    vi.spyOn(api, 'previewSubjectManualAssignment').mockResolvedValue(preview({ alreadyEffective: true, wouldChange: false }));
    open();
    const dialog = await screen.findByRole('dialog', { name: 'Assign owner' });
    await within(dialog).findByRole('option', { name: 'Risk' });
    fireEvent.change(within(dialog).getByLabelText('Owner team'), { target: { value: 'team-1' } });
    fireEvent.change(within(dialog).getByLabelText('Reason (required)'), { target: { value: 'why' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    expect(await within(dialog).findByText(/already the effective owner/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Confirm assignment' })).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText('Owner team'), { target: { value: 'team-2' } });
    expect(within(dialog).queryByText('Preview', { selector: 'strong' })).not.toBeInTheDocument();
  });

  it('shows a plain state for a 404 and keeps the draft on a failure', async () => {
    vi.spyOn(api, 'listOwnershipTeams').mockResolvedValue([team]);
    vi.spyOn(api, 'previewSubjectManualAssignment').mockRejectedValueOnce(new ApiError('nf', 404)).mockResolvedValue(preview());
    vi.spyOn(api, 'createSubjectManualAssignment').mockRejectedValue(new Error('Server down'));
    open();
    const dialog = await screen.findByRole('dialog', { name: 'Assign owner' });
    await within(dialog).findByRole('option', { name: 'Payments' });
    fireEvent.change(within(dialog).getByLabelText('Owner team'), { target: { value: 'team-1' } });
    fireEvent.change(within(dialog).getByLabelText('Reason (required)'), { target: { value: 'because' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    expect(await within(dialog).findByText(/no ownership record yet/)).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Confirm assignment' })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm assignment' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Server down');
    expect(within(dialog).getByLabelText('Reason (required)')).toHaveValue('because');
  });
});
