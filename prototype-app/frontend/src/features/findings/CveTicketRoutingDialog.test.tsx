import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { cveWorkbenchApi } from '../cve-workbench/api';
import type { TicketPreview } from '../connect/types';
import { CveTicketRoutingDialog } from './CveTicketRoutingDialog';
import type { CveTicketTarget } from './useCveTicketRouting';

const TEAM_ID = '11111111-2222-3333-4444-555555555555';
const target: CveTicketTarget = {
  cveId: 'CVE-2026-1',
  componentIds: ['c1', 'c2'],
  base: { findingTitle: 'CVE-2026-1', severity: 'HIGH', inKev: false, priority: '2', affectedAssets: [] },
};

const canonical = (overrides: Partial<TicketPreview> = {}): TicketPreview => ({
  canonical: true,
  batches: [
    { bucket: 'TEAM', teamId: TEAM_ID.toUpperCase(), teamName: 'Payments', assignmentGroup: 'SN-PAY', routingSource: 'TEAM_MAPPING', findingIds: ['f1', 'f2'] },
    { bucket: 'UNOWNED', teamId: null, teamName: null, assignmentGroup: 'SN-DEFAULT', routingSource: 'TENANT_DEFAULT', findingIds: ['f3'] },
  ],
  unroutable: [{ findingId: 'f4', displayId: 'F-4', bucket: 'CONFLICT', teamId: null, reason: 'Ownership is in conflict' }],
  excluded: [{ findingId: 'f5', displayId: 'F-5', reason: 'Already ticketed' }],
  tenantDefaultGroup: 'SN-DEFAULT', routingHash: 'h1', expiresAt: '2026-11-16T10:00:00Z', ...overrides,
});

afterEach(() => vi.restoreAllMocks());

function open() {
  const onCreated = vi.fn();
  const onClose = vi.fn();
  renderWithProviders(<CveTicketRoutingDialog target={target} open onClose={onClose} onCreated={onCreated} />);
  return { onCreated, onClose };
}

describe('CveTicketRoutingDialog', () => {
  it('rendersOneRowPerBatchWhenCanonical', async () => {
    vi.spyOn(api, 'previewTickets').mockResolvedValue(canonical());
    open();
    expect(await screen.findByText('Payments')).toBeInTheDocument();
    expect(screen.getByText('SN-PAY')).toBeInTheDocument();
    expect(screen.getByText('Team mapping')).toBeInTheDocument();
    expect(screen.getByText('Unowned')).toBeInTheDocument();
    expect(screen.getByText('Tenant default group')).toBeInTheDocument();
    expect(screen.getAllByRole('listitem', { name: /routing batch/i })).toHaveLength(2);
    expect(screen.getByText(/F-4: Ownership is in conflict/)).toBeInTheDocument();
    expect(screen.getByText(/1 finding excluded/)).toBeInTheDocument();
  });

  it('sendsRoutingHashAndBatchOverridesOnCreate', async () => {
    const preview = vi.spyOn(api, 'previewTickets').mockResolvedValue(canonical());
    const create = vi.spyOn(cveWorkbenchApi, 'createCveTickets').mockResolvedValue([]);
    const { onCreated } = open();
    await screen.findByText('Payments');
    fireEvent.click(screen.getByRole('button', { name: 'Override Payments' }));
    fireEvent.change(screen.getByLabelText('Override assignment group'), { target: { value: 'SN-OTHER' } });
    fireEvent.change(screen.getByLabelText('Reason for the override'), { target: { value: 'Shared service' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply override' }));
    await waitFor(() => expect(preview).toHaveBeenLastCalledWith(expect.objectContaining({
      batchOverrides: { [`TEAM:${TEAM_ID}`]: { assignmentGroup: 'SN-OTHER', reason: 'Shared service' } },
    })));
    fireEvent.click(await screen.findByRole('button', { name: 'Create ticket' }));
    await waitFor(() => expect(create).toHaveBeenCalledWith('CVE-2026-1', {
      ...target.base, componentIds: ['c1', 'c2'], routingHash: 'h1',
      batchOverrides: { [`TEAM:${TEAM_ID}`]: { assignmentGroup: 'SN-OTHER', reason: 'Shared service' } },
    }));
    await waitFor(() => expect(onCreated).toHaveBeenCalledWith([]));
  });

  it('legacyPreviewCreatesWithoutHash', async () => {
    vi.spyOn(api, 'previewTickets').mockResolvedValue(canonical({ canonical: false, batches: [], routingHash: null }));
    const create = vi.spyOn(cveWorkbenchApi, 'createCveTickets').mockResolvedValue([]);
    open();
    expect(await screen.findByText(/follows the existing behaviour/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Create ticket' }));
    await waitFor(() => expect(create).toHaveBeenCalledWith('CVE-2026-1', { ...target.base, componentIds: ['c1', 'c2'] }));
  });

  it('routingChangedReplacesPreviewAndBlocksCreate', async () => {
    vi.spyOn(api, 'previewTickets').mockResolvedValue(canonical());
    const fresh = canonical({
      batches: [{ bucket: 'TEAM', teamId: TEAM_ID, teamName: 'Platform', assignmentGroup: 'SN-PLAT', routingSource: 'TEAM_MAPPING', findingIds: ['f1'] }],
      routingHash: 'h2',
    });
    vi.spyOn(cveWorkbenchApi, 'createCveTickets').mockRejectedValue(
      new ApiError('changed', 409, { code: 'TICKET_ROUTING_CHANGED', preview: fresh }));
    open();
    await screen.findByText('Payments');
    fireEvent.click(screen.getByRole('button', { name: 'Create ticket' }));
    expect(await screen.findByText('Routing changed; review and confirm again')).toBeInTheDocument();
    expect(screen.getByText('Platform')).toBeInTheDocument();
    expect(screen.queryByText('Payments')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create ticket' })).toBeDisabled();
    fireEvent.click(screen.getByRole('checkbox', { name: /reviewed the updated routing/i }));
    expect(screen.getByRole('button', { name: 'Create ticket' })).toBeEnabled();
  });

  it('overrideRequiresReason', async () => {
    vi.spyOn(api, 'previewTickets').mockResolvedValue(canonical());
    open();
    await screen.findByText('Payments');
    fireEvent.click(screen.getByRole('button', { name: 'Override Payments' }));
    fireEvent.change(screen.getByLabelText('Override assignment group'), { target: { value: 'SN-OTHER' } });
    expect(screen.getByRole('button', { name: 'Apply override' })).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Reason for the override'), { target: { value: '  ' } });
    expect(screen.getByRole('button', { name: 'Apply override' })).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Reason for the override'), { target: { value: 'Because' } });
    expect(screen.getByRole('button', { name: 'Apply override' })).toBeEnabled();
  });
});
