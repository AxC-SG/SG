import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, type ApplicationRiskSummary } from '../../api/client';
import { renderWithProviders } from '../../test/test-utils';
import { ApplicationsDashboard } from './ApplicationsDashboard';

const app: ApplicationRiskSummary = { assetId: 'a', assetName: 'Scoutgrid', assetIdentifier: 'urn:scoutgrid:application:a',
  businessCriticality: 'MEDIUM', bomTypes: ['SBOM', 'CBOM', 'AI_BOM'], totalComponents: 20, vulnerableComponents: 0,
  eolComponents: 0, criticalCveCount: 0, highCveCount: 0, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 0,
  riskScore: 0, riskLevel: 'NONE', lastIngestedAt: null, findingCount: 0, cryptoComponents: 17,
  cryptoFindingCount: 6, declaredAiComponents: 1, cryptoRiskScore: 0, evaluationStatus: 'IN_PROGRESS' };
describe('ApplicationsDashboard coverage', () => {
  afterEach(() => vi.restoreAllMocks());
  it('shows pending evaluation and separates crypto findings and declared AI resources from CVEs', async () => {
    vi.spyOn(api, 'getApplicationRisk').mockResolvedValue([app]);
    renderWithProviders(<ApplicationsDashboard />);
    expect(await screen.findByText('Evaluation in progress')).toBeInTheDocument();
    expect(screen.getByText(/17 cryptographic assets · 6 open crypto policy findings/)).toBeInTheDocument();
    expect(screen.getByText(/1 declared AI resources/)).toBeInTheDocument();
    expect(screen.getByText('Scout Risk Score / 10')).toBeInTheDocument();
  });
});
