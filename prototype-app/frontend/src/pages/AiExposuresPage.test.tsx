import { Route, Routes } from 'react-router-dom';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../api/client';
import { PageHeaderRegistryContext } from '../app/pageHeaderState';
import { ActorContextState } from '../features/auth/context';
import { renderWithProviders } from '../test/test-utils';
import { AiExposuresPage } from './AiExposuresPage';

const ANALYST = {
  creator: false, principal: 'analyst@example.com', userId: 'user-1', tenantId: 'tenant-1',
  tenantName: 'Acme', roles: ['ROLE_SECURITY_ANALYST'],
};

function exposureDetail(findingId: string | null) {
  return {
    exposure: {
      id: 'exposure-1', correlationId: 'R2_EXTERNAL_SENSITIVE_ACCESS', correlationVersion: '2.0.0',
      title: 'Externally reachable AI path', severity: 'CRITICAL', state: 'VALIDATED_EXPOSURE', status: 'OPEN',
      confidence: 0.9, rootCauseArtifactId: 'artifact-1', firstObservedAt: '2026-08-01T00:00:00Z',
      lastObservedAt: '2026-08-02T00:00:00Z', findingId, affectedSystems: 1, impact: 'impact',
      rootCause: 'cause', breakpoint: 'break', confidenceMethod: 'HOST',
    },
    observations: [],
    associations: [],
  };
}

function ExposureRoute() {
  return <Routes><Route path="/findings/ai/exposures/:exposureId" element={<AiExposuresPage />} /></Routes>;
}

describe('AiExposuresPage', () => {
  afterEach(() => vi.restoreAllMocks());

  it('renders hypothesis state separately from validated findings', async () => {
    vi.spyOn(api, 'listAiGridExposures').mockResolvedValue({
      nextCursor: null,
      items: [{
        id: 'exposure-1', correlationId: 'R2_EXTERNAL_SENSITIVE_ACCESS', correlationVersion: '2.0.0',
        title: 'Externally reachable AI path to sensitive data', severity: 'CRITICAL',
        state: 'EXPOSURE_HYPOTHESIS', status: 'OPEN', confidence: 0.6,
        rootCauseArtifactId: 'artifact-1', firstObservedAt: '2026-08-01T00:00:00Z',
        lastObservedAt: '2026-08-02T00:00:00Z', findingId: null, affectedSystems: 1,
        impact: 'Potential sensitive-data access', rootCause: 'Authentication requires validation',
        breakpoint: 'Require strong authentication', confidenceMethod: 'HYPOTHESIS_PROXY',
      }],
    });

    renderWithProviders(<AiExposuresPage />);

    expect(await screen.findByText('Externally reachable AI path to sensitive data')).toBeInTheDocument();
    expect(screen.getByText('EXPOSURE HYPOTHESIS')).toBeInTheDocument();
    // The pill carries the wrapping class, so a long state never overflows into the Owner column.
    expect(screen.getByText('EXPOSURE HYPOTHESIS')).toHaveClass('ai-exposure-state');
    expect(screen.getByText('60%')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Externally reachable AI path to sensitive data' }))
      .toHaveAttribute('href', '/findings/ai/exposures/exposure-1');
  });

  it('puts the page or exposure title in the top bar without repeating it below', async () => {
    vi.spyOn(api, 'listAiGridExposures').mockResolvedValue({ nextCursor: null, items: [] });
    vi.spyOn(api, 'listAiExposurePriorities').mockResolvedValue([]);
    vi.spyOn(api, 'getAiGridExposure').mockResolvedValue(exposureDetail(null) as never);
    const register = vi.fn();
    const registry = { register, clear: vi.fn() };
    const list = renderWithProviders(<PageHeaderRegistryContext.Provider value={registry}><AiExposuresPage /></PageHeaderRegistryContext.Provider>);
    expect(register).toHaveBeenLastCalledWith(expect.objectContaining({ title: 'AI Exposures' }));
    expect(screen.queryByRole('heading', { name: 'AI Exposures' })).not.toBeInTheDocument();
    list.unmount();

    renderWithProviders(<PageHeaderRegistryContext.Provider value={registry}><ExposureRoute /></PageHeaderRegistryContext.Provider>,
      { initialEntries: ['/findings/ai/exposures/exposure-1'] });
    expect(await screen.findByRole('heading', { name: 'Root cause' })).toBeInTheDocument();
    expect(register).toHaveBeenLastCalledWith(expect.objectContaining({ title: 'Externally reachable AI path' }));
    expect(screen.queryByRole('heading', { name: 'Externally reachable AI path' })).not.toBeInTheDocument();
  });

  it('rendersTheExposureOwnerFromTheEnvelope', async () => {
    const exposure = (id: string) => ({
      id, correlationId: 'R2', correlationVersion: '2.0.0', title: `Exposure ${id}`, severity: 'HIGH', state: 'VALIDATED_EXPOSURE' as const,
      status: 'OPEN' as const, confidence: 0.9, rootCauseArtifactId: 'artifact-1', firstObservedAt: '2026-08-01T00:00:00Z',
      lastObservedAt: '2026-08-02T00:00:00Z', findingId: null, affectedSystems: 1, impact: 'i', rootCause: 'r', breakpoint: 'b',
      confidenceMethod: 'HOST',
    });
    const priority = (id: string, ownership: unknown) => ({
      id, title: id, severity: 'HIGH', priority: 70, severityPoints: 27, confidencePoints: 20, publicExposurePoints: 0,
      criticalityPoints: 0, recencyPoints: 10, activityPoints: 0, confidence: 0.9, rootCauseArtifactId: 'artifact-1', breakpoint: 'b',
      owner: 'UNOWNED', provider: 'AWS', accountId: '111', lastObservedAt: '2026-08-02T00:00:00Z', ownership,
    });
    vi.spyOn(api, 'listAiGridExposures').mockResolvedValue({ nextCursor: null, items: [exposure('e1'), exposure('e2'), exposure('e3')] });
    vi.spyOn(api, 'listAiExposurePriorities').mockResolvedValue([
      priority('e1', { ownershipStatus: 'OWNED', ownerTeam: 'Payments' }),
      priority('e2', { ownershipStatus: 'CONFLICT' }),
      priority('e3', { ownershipStatus: 'UNOWNED' }),
    ] as never);
    renderWithProviders(<AiExposuresPage />);

    const table = (await screen.findByText('Exposure e1')).closest('table') as HTMLElement;
    await waitFor(() => expect(table).toHaveTextContent('Payments'));
    expect(table).toHaveTextContent('Ownership conflict');
    expect(table).toHaveTextContent('No owner team');
  });

  it('reports a failed exposure list with retry instead of an empty table', async () => {
    const list = vi.spyOn(api, 'listAiGridExposures')
      .mockRejectedValueOnce(new Error('boom'))
      .mockResolvedValue({ nextCursor: null, items: [] });
    vi.spyOn(api, 'listAiExposurePriorities').mockResolvedValue([]);

    renderWithProviders(<AiExposuresPage />);

    expect(await screen.findByRole('alert')).toHaveTextContent('Exposures could not be loaded.');
    expect(screen.queryByText('No exposure paths observed.')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry exposures' }));
    expect(await screen.findByText('No exposure paths observed.')).toBeInTheDocument();
    expect(list).toHaveBeenCalledTimes(2);
  });

  it('markFalsePositiveSucceeds', async () => {
    vi.spyOn(api, 'getAiGridExposure').mockResolvedValue(exposureDetail('finding-9') as never);
    const workflow = vi.spyOn(api, 'updateFindingWorkflow').mockResolvedValue({} as never);
    const disposition = vi.spyOn(api, 'dispositionAiGridExposure').mockResolvedValue(undefined as never);

    renderWithProviders(
      <ActorContextState.Provider value={ANALYST}><ExposureRoute /></ActorContextState.Provider>,
      { route: '/findings/ai/exposures/exposure-1' },
    );

    fireEvent.click(await screen.findByRole('button', { name: 'Mark false positive' }));
    // The justification is mandatory: there is no default reason.
    const dialog = await screen.findByRole('dialog', { name: 'Mark as False Positive' });
    const submit = within(dialog).getByRole('button', { name: 'Mark False Positive' });
    expect(submit).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText('Justification'), { target: { value: 'Scanner misread' } });
    fireEvent.click(submit);
    await waitFor(() => expect(workflow).toHaveBeenCalledWith('finding-9', expect.objectContaining({
      status: 'SUPPRESSED', exceptionType: 'FALSE_POSITIVE', suppressionReason: 'Scanner misread', actor: 'analyst@example.com',
    })));
    expect(await screen.findByText('Exposure marked as a false positive.')).toBeInTheDocument();
    expect(disposition).not.toHaveBeenCalled();
  });

  it('offers the request flow when tenant policy refuses a direct false positive', async () => {
    vi.spyOn(api, 'getAiGridExposure').mockResolvedValue(exposureDetail('finding-9') as never);
    vi.spyOn(api, 'updateFindingWorkflow').mockRejectedValue(new ApiError(
      '[EXCEPTION_REQUEST_REQUIRED] Tenant policy requires an approved suppression request', 409,
      { code: 'EXCEPTION_REQUEST_REQUIRED', error: 'Tenant policy requires an approved suppression request' }));
    const request = vi.spyOn(api, 'requestFindingSuppression').mockResolvedValue({} as never);

    renderWithProviders(
      <ActorContextState.Provider value={ANALYST}><ExposureRoute /></ActorContextState.Provider>,
      { route: '/findings/ai/exposures/exposure-1' },
    );

    fireEvent.click(await screen.findByRole('button', { name: 'Mark false positive' }));
    fireEvent.change(within(await screen.findByRole('dialog', { name: 'Mark as False Positive' })).getByLabelText('Justification'),
      { target: { value: 'Scanner misread' } });
    fireEvent.click(screen.getByRole('button', { name: 'Mark False Positive' }));
    expect(await screen.findByText(/Tenant policy requires an approved request/)).toBeInTheDocument();
    expect(screen.queryByText('The false positive could not be saved. Try again.')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Request exception' }));
    const dialog = await screen.findByRole('dialog', { name: 'Request exception' });
    // The justification carries over and a false positive request needs no compensating control.
    expect(within(dialog).getByLabelText('Reason')).toHaveValue('Scanner misread');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Submit Request' }));
    await waitFor(() => expect(request).toHaveBeenCalledWith('finding-9', expect.objectContaining({
      exceptionType: 'FALSE_POSITIVE', reason: 'Scanner misread', compensatingControl: null, proposedSuppressedUntil: null,
    })));
  });

  it('offers no false positive action while the exposure has no finding', async () => {
    vi.spyOn(api, 'getAiGridExposure').mockResolvedValue(exposureDetail(null) as never);

    renderWithProviders(<ExposureRoute />, { route: '/findings/ai/exposures/exposure-1' });

    expect(await screen.findByRole('button', { name: 'Accept exposure' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Mark false positive' })).not.toBeInTheDocument();
  });
});
