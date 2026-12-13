import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, type BomEvaluationJob } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { BomEvaluationPanel } from './BomEvaluationPanel';
const job: BomEvaluationJob = { id: 'run-1', bom_id: 'bom-1', mode: 'ALL', status: 'RUNNING', total: 100,
  processed: 25, warnings: 3, attempts: 0, created_at: '2026-12-05T10:00:00Z', started_at: '2026-12-05T10:00:00Z',
  updated_at: '2026-12-05T10:00:10Z', completed_at: null };
describe('BOM evaluation controls', () => {
  afterEach(() => vi.restoreAllMocks());
  it('shows committed progress and warnings while preventing duplicate work', async () => {
    vi.spyOn(api, 'listBomEvaluations').mockResolvedValue([job]);
    vi.spyOn(api, 'getBomEvaluationEvents').mockResolvedValue([{ id: 1, level: 'WARNING', code: 'UNMAPPED_COMPONENTS', message: '3 entries need identity evidence', created_at: job.created_at }]);
    vi.spyOn(api, 'getBomEvaluationOutcomes').mockResolvedValue([{ unit_kind: 'SOFTWARE', status: 'DONE', outcome: 'UNKNOWN', count: 3 }]);
    const cancel = vi.spyOn(api, 'cancelBomEvaluation').mockResolvedValue();
    renderWithProviders(<BomEvaluationPanel bomId="bom-1" />);
    expect(await screen.findByText(/25 \/ 100 work units/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Evaluate / Re-evaluate' })).toBeDisabled();
    expect(await screen.findByText(/3 entries need identity evidence/)).toBeInTheDocument();
    expect(await screen.findByText('SOFTWARE · UNKNOWN: 3')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel after current batch' }));
    await waitFor(() => expect(cancel).toHaveBeenCalledWith('run-1'));
  });
  it('queues the chosen mode and shows submission errors', async () => {
    vi.spyOn(api, 'listBomEvaluations').mockResolvedValue([]);
    const start = vi.spyOn(api, 'startBomEvaluation').mockRejectedValue(new Error('Queue unavailable'));
    renderWithProviders(<BomEvaluationPanel bomId="bom-1" />);
    fireEvent.change(screen.getByLabelText('Evaluation mode'), { target: { value: 'UNRESOLVED' } });
    fireEvent.click(screen.getByRole('button', { name: 'Evaluate / Re-evaluate' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Queue unavailable');
    expect(start).toHaveBeenCalledWith('bom-1', 'UNRESOLVED');
  });
});
