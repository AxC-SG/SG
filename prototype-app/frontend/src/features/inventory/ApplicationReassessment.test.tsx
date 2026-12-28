import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, type BomEvaluationJob } from '../../api/client';
import { createTestQueryClient, renderWithProviders } from '../../test/test-utils';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { ApplicationReassessment } from './ApplicationReassessment';

const actor: ActorContext = { creator: false, principal: 'test', userId: 'test', tenantId: 'tenant', tenantName: 'Tenant', roles: ['TENANT_ADMIN'] };
const job: BomEvaluationJob = { id: 'job', bom_id: 'bom', mode: 'ALL', status: 'RUNNING', total: 10, processed: 3, warnings: 1, attempts: 0, created_at: '2026-11-02T10:00:00Z', updated_at: '2026-11-02T10:01:00Z', started_at: null, completed_at: null };
const initial = { activeBomCount: 2, jobs: [] as BomEvaluationJob[], lastAssessedAt: null as string | null };
function render(roles = actor.roles) {
  return renderWithProviders(<ActorContextState.Provider value={{ ...actor, roles }}><ApplicationReassessment applicationId="app" /></ActorContextState.Provider>);
}
describe('Application reassessment', () => {
  afterEach(() => vi.restoreAllMocks());
  it('queues full application scope once and shows persisted progress', async () => {
    const status = vi.spyOn(api, 'getApplicationEvaluationStatus').mockResolvedValue(initial);
    const start = vi.spyOn(api, 'startBomEvaluationScope').mockImplementation(async () => {
      status.mockResolvedValue({ ...initial, jobs: [job] });
      return [{ id: 'job', bomId: 'bom' }];
    });
    render();
    const button = await screen.findByRole('button', { name: 'Reassess application' });
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    expect(await screen.findByText(/3 \/ 10 work units/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reassessing…' })).toBeDisabled();
    expect(start).toHaveBeenCalledExactlyOnceWith({ scope: 'APPLICATION', targetId: 'app', mode: 'ALL' });
    expect(screen.getByRole('progressbar')).toHaveAttribute('value', '3');
  });
  it('does not invalidate loaded results just because an existing completed assessment is first displayed', async () => {
    vi.spyOn(api, 'getApplicationEvaluationStatus').mockResolvedValue({ ...initial, jobs: [{ ...job, status: 'SUCCEEDED' }] });
    const client = createTestQueryClient();
    const refresh = vi.spyOn(client, 'invalidateQueries');
    renderWithProviders(<ActorContextState.Provider value={actor}><ApplicationReassessment applicationId="app" /></ActorContextState.Provider>, { queryClient: client });
    await screen.findByText(/Latest BOM evaluations completed/);
    expect(refresh).not.toHaveBeenCalled();
    client.setQueryData(['application-evaluation', actor.tenantId, 'app'], { ...initial, jobs: [{ ...job, status: 'SUCCEEDED', updated_at: '2026-11-02T11:00:00Z' }] });
    await waitFor(() => expect(refresh).toHaveBeenCalledWith({ queryKey: ['bom-components'] }));
  });

  it('refreshes application results when a running job completes', async () => {
    vi.spyOn(api, 'getApplicationEvaluationStatus').mockResolvedValue({ ...initial, jobs: [job] });
    const client = createTestQueryClient();
    const refresh = vi.spyOn(client, 'invalidateQueries');
    renderWithProviders(<ActorContextState.Provider value={actor}><ApplicationReassessment applicationId="app" /></ActorContextState.Provider>, { queryClient: client });
    await screen.findByRole('button', { name: 'Reassessing…' });
    client.setQueryData(['application-evaluation', actor.tenantId, 'app'], { ...initial, jobs: [{ ...job, status: 'SUCCEEDED', processed: 10, completed_at: '2026-11-02T10:02:00Z' }] });
    await waitFor(() => expect(refresh).toHaveBeenCalledWith({ queryKey: ['app-cves'] }));
    expect(refresh).toHaveBeenCalledWith({ queryKey: ['cbom'] });
    expect(refresh).toHaveBeenCalledWith({ queryKey: ['findings'] });
  });
  it('opens grouped component warnings with BOM types and reasons', async () => {
    vi.spyOn(api, 'getApplicationEvaluationStatus').mockResolvedValue({ ...initial, jobs: [{ ...job, status: 'SUCCEEDED', warnings: 2 }] });
    const details = vi.spyOn(api, 'getApplicationEvaluationWarnings').mockResolvedValue([{ component: 'native-lib', version: '1.0', identity: 'pkg:maven/example/native-lib@1.0?classifier=linux', reasonCode: 'UNKNOWN_APPLICABILITY', reason: 'Applicability could not be determined.', bomTypes: ['AI_BOM', 'SBOM'], occurrences: 2 }]);
    render();
    const button = await screen.findByRole('button', { name: '2 warnings' });
    expect(details).not.toHaveBeenCalled();
    fireEvent.click(button);
    expect(await screen.findByRole('table', { name: 'Affected components and warning reasons' })).toHaveTextContent('native-lib');
    expect(screen.getByText('AI BOM, SBOM')).toBeInTheDocument();
    expect(screen.getByText('Applicability could not be determined.')).toBeInTheDocument();
    expect(screen.getByText(/1 grouped warnings · 2 occurrences/)).toBeInTheDocument();
    expect(button).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(button);
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });
  it('retries a warning detail failure without losing assessment status', async () => {
    vi.spyOn(api, 'getApplicationEvaluationStatus').mockResolvedValue({ ...initial, jobs: [{ ...job, status: 'SUCCEEDED' }] });
    const details = vi.spyOn(api, 'getApplicationEvaluationWarnings').mockRejectedValue(new Error('Offline'));
    render(['READ_ONLY_AUDITOR']);
    fireEvent.click(await screen.findByRole('button', { name: '1 warnings' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Warning details could not be loaded');
    details.mockResolvedValue([]);
    fireEvent.click(screen.getByRole('button', { name: 'Retry warning details' }));
    expect(await screen.findByText('No component warnings are available for the latest evaluations.')).toBeInTheDocument();
  });
  it('retains the last full timestamp while a subsequent assessment fails', async () => {
    vi.spyOn(api, 'getApplicationEvaluationStatus').mockResolvedValue({ ...initial, lastAssessedAt: '2026-11-01T10:00:00Z', jobs: [{ ...job, status: 'FAILED', failure_code: 'INPUTS_CHANGED' }] });
    render();
    expect(await screen.findByRole('alert')).toHaveTextContent('Previous assessment results are retained');
    expect(document.querySelector('time')).toHaveAttribute('datetime', '2026-11-01T10:00:00Z');
  });
  it('allows auditors to see status without offering an execution action', async () => {
    vi.spyOn(api, 'getApplicationEvaluationStatus').mockResolvedValue(initial);
    render(['READ_ONLY_AUDITOR']);
    await screen.findByText(/Not yet assessed/);
    expect(screen.queryByRole('button', { name: 'Reassess application' })).not.toBeInTheDocument();
  });
  it('blocks execution when status is unavailable and supports retry', async () => {
    const status = vi.spyOn(api, 'getApplicationEvaluationStatus').mockRejectedValue(new Error('Offline'));
    render();
    expect(await screen.findByRole('alert')).toHaveTextContent('could not be loaded');
    expect(screen.getByRole('button', { name: 'Reassess application' })).toBeDisabled();
    status.mockResolvedValue({ ...initial, activeBomCount: 0 });
    fireEvent.click(screen.getByRole('button', { name: 'Retry assessment status' }));
    expect(await screen.findByText('No active BOMs are available to reassess.')).toBeInTheDocument();
  });
});
