import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { EcosystemMatchRatePanel } from './EcosystemMatchRatePanel';

describe('EcosystemMatchRatePanel', () => {
  afterEach(() => vi.restoreAllMocks());

  it('lists match and false-positive rates per ecosystem', async () => {
    vi.spyOn(api, 'getEcosystemMatchRates').mockResolvedValue({
      generatedAt: '2026-12-12T10:00:00Z',
      tenantsMeasured: 3,
      tenantsFailed: 1,
      ecosystems: [
        { ecosystem: 'pypi', identifiedComponents: 1200, matchedComponents: 300, applicableComponents: 120,
          componentsWithFindings: 40, findings: 52, falsePositiveFindings: 4, matchRatePercent: 25, falsePositiveRatePercent: 7.7 },
        { ecosystem: 'npm', identifiedComponents: 800, matchedComponents: 0, applicableComponents: 0,
          componentsWithFindings: 0, findings: 0, falsePositiveFindings: 0, matchRatePercent: 0, falsePositiveRatePercent: 0 },
      ],
    });
    renderWithProviders(<EcosystemMatchRatePanel />);

    const table = await screen.findByLabelText('Package advisory match rate by ecosystem');
    const pypi = within(table).getByText('pypi').closest('.ops-table-row') as HTMLElement;
    expect(within(pypi).getByText('1,200')).toBeInTheDocument();
    expect(within(pypi).getByText('25.0%')).toBeInTheDocument();
    expect(within(pypi).getByText('4 (7.7%)')).toBeInTheDocument();
    expect(screen.getByText(/3 tenants measured/)).toBeInTheDocument();
    expect(screen.getByText('1 tenant could not be measured; their counts are missing.')).toBeInTheDocument();
  });

  it('says when there is nothing to measure', async () => {
    vi.spyOn(api, 'getEcosystemMatchRates').mockResolvedValue({
      generatedAt: '2026-12-12T10:00:00Z', tenantsMeasured: 1, tenantsFailed: 0, ecosystems: [],
    });
    renderWithProviders(<EcosystemMatchRatePanel />);
    expect(await screen.findByText('No active components with a package URL and version yet.')).toBeInTheDocument();
  });

  it('reports a load failure with a retry', async () => {
    vi.spyOn(api, 'getEcosystemMatchRates').mockRejectedValue(new Error('forbidden'));
    renderWithProviders(<EcosystemMatchRatePanel />);
    expect(await screen.findByText('Match rates could not be loaded: forbidden')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});
