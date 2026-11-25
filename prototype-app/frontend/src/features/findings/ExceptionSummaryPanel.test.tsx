import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ExceptionSummaryPanel } from './ExceptionSummaryPanel';
import type { FindingExceptionSummary } from './types';

const SUPPRESSED = {
  status: 'SUPPRESSED' as const,
  exceptionType: 'ACCEPTED_RISK' as const,
  suppressionReason: 'Air-gapped host',
  suppressedUntil: '2099-06-30T00:00:00Z',
  suppressedByRuleId: undefined,
  suppressedByRuleName: undefined,
};

const OPEN = { ...SUPPRESSED, status: 'OPEN' as const, exceptionType: undefined, suppressionReason: undefined, suppressedUntil: undefined };

function summary(overrides: Partial<FindingExceptionSummary> = {}): FindingExceptionSummary {
  return {
    findingId: 'f-1', findingKind: 'VULNERABILITY', findingStatus: 'SUPPRESSED', exceptionType: 'ACCEPTED_RISK',
    exceptionState: 'ACTIVE', reason: 'Air-gapped host', compensatingControl: 'No inbound network path',
    suppressedUntil: '2099-06-30T00:00:00Z',
    currentOwnerTeam: { id: 'team-id', name: 'Identity' }, currentOwnershipStatus: 'OWNED',
    requestStatus: 'APPROVED', requestedBy: 'analyst@example.com', requestedAt: '2026-11-01T00:00:00Z',
    ownerTeamAtRequest: { id: 'team-pay', name: 'Payments' },
    decidedBy: 'admin@example.com', decidedAt: '2026-11-03T00:00:00Z',
    ownerTeamAtDecision: { id: 'team-id', name: 'Identity' },
    ...overrides,
  };
}

function value(panel: HTMLElement, label: string) {
  return within(panel).getByText(label).nextSibling as HTMLElement;
}

describe('ExceptionSummaryPanel', () => {
  afterEach(() => vi.restoreAllMocks());

  it('panelShowsOwnerAtRequestAndDecisionSeparately', async () => {
    vi.spyOn(api, 'getFindingExceptionSummary').mockResolvedValue(summary());
    renderWithProviders(<ExceptionSummaryPanel findingId="f-1" finding={SUPPRESSED} canViewDetail />);

    const panel = await screen.findByLabelText('Exception');
    expect(await within(panel).findByText('No inbound network path')).toBeInTheDocument();
    // The owner changed from Payments to Identity between the request and the decision, so each is shown as recorded.
    expect(value(panel, 'Owner at request')).toHaveTextContent('Payments');
    expect(value(panel, 'Owner at decision')).toHaveTextContent('Identity');
    expect(value(panel, 'Current owner')).toHaveTextContent('Identity');
    expect(value(panel, 'Requested by')).toHaveTextContent('analyst@example.com');
    expect(value(panel, 'Decided by')).toHaveTextContent('admin@example.com');
    expect(value(panel, 'Type')).toHaveTextContent('Accepted Risk');
    expect(value(panel, 'Reopening')).toHaveTextContent(/Reopens automatically in \d+ days/);
  });

  it('says so when a snapshot was not recorded instead of showing another owner in its place', async () => {
    vi.spyOn(api, 'getFindingExceptionSummary').mockResolvedValue(summary({
      ownerTeamAtRequest: null, requestedBy: null, requestStatus: null, ownerTeamAtDecision: null,
    }));
    renderWithProviders(<ExceptionSummaryPanel findingId="f-1" finding={SUPPRESSED} canViewDetail />);

    const panel = await screen.findByLabelText('Exception');
    expect(await within(panel).findAllByText('Not recorded')).toHaveLength(2);
    expect(value(panel, 'Current owner')).toHaveTextContent('Identity');
  });

  it('keeps the compensating control and approver away from a viewer without workflow access', async () => {
    const load = vi.spyOn(api, 'getFindingExceptionSummary').mockResolvedValue(summary());
    renderWithProviders(<ExceptionSummaryPanel findingId="f-1" finding={SUPPRESSED} canViewDetail={false} />);

    const panel = await screen.findByLabelText('Exception');
    expect(within(panel).getByText('Air-gapped host')).toBeInTheDocument();
    expect(within(panel).queryByText('No inbound network path')).not.toBeInTheDocument();
    expect(within(panel).getByText(/visible to security analysts and tenant administrators/)).toBeInTheDocument();
    expect(load).not.toHaveBeenCalled();
  });

  it('shows a pending request on a finding that is still open and reports its state', async () => {
    vi.spyOn(api, 'getFindingExceptionSummary').mockResolvedValue(summary({
      findingStatus: 'OPEN', exceptionState: 'REQUESTED', requestStatus: 'REQUESTED', decidedBy: null, decidedAt: null, ownerTeamAtDecision: null,
    }));
    const onState = vi.fn();
    renderWithProviders(<ExceptionSummaryPanel findingId="f-1" finding={OPEN} canViewDetail onStateChange={onState} />);

    const panel = await screen.findByLabelText('Exception');
    expect(within(panel).getByText('Exception requested')).toBeInTheDocument();
    expect(value(panel, 'Requested type')).toHaveTextContent('accepted risk');
    expect(onState).toHaveBeenLastCalledWith('REQUESTED');
  });

  it('renders nothing for an open finding with no request', async () => {
    const load = vi.spyOn(api, 'getFindingExceptionSummary').mockResolvedValue(summary({
      findingStatus: 'OPEN', exceptionState: 'NONE', exceptionType: null, reason: null, compensatingControl: null,
    }));
    const { container } = renderWithProviders(<ExceptionSummaryPanel findingId="f-1" finding={OPEN} canViewDetail />);

    await vi.waitFor(() => expect(load).toHaveBeenCalled());
    expect(container.querySelector('[aria-label="Exception"]')).toBeNull();
  });

  it('reports a failed summary load without hiding what the page already knows', async () => {
    vi.spyOn(api, 'getFindingExceptionSummary').mockRejectedValue(new Error('boom'));
    renderWithProviders(<ExceptionSummaryPanel findingId="f-1" finding={SUPPRESSED} canViewDetail />);

    expect(await screen.findByText('Exception details could not be loaded.')).toBeInTheDocument();
    expect(screen.getByText('Air-gapped host')).toBeInTheDocument();
  });
});
