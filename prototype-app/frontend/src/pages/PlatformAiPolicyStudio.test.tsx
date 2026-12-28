import { fireEvent, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import { buildCatalogPolicy } from '../features/ai-security/catalogPolicy.testdata';
import { renderWithProviders } from '../test/test-utils';
import { PlatformAiPolicyStudio } from './PlatformAiPolicyStudio';

describe('PlatformAiPolicyStudio', () => {
  afterEach(() => vi.restoreAllMocks());

  it('shows each policy with its status, version and framework mapping, and filters by status and control', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([
      buildCatalogPolicy(),
      buildCatalogPolicy({ policyId: 'AGCF-SVC-007', name: 'No private endpoint', paused: true, frameworkMappings: [] }),
      buildCatalogPolicy({ policyId: 'AGCF-DAT-013', name: 'Transport is not encrypted', lifecycle: 'DRAFT', provider: 'AZURE', frameworkMappings: [] }),
      buildCatalogPolicy({ policyId: 'AGCF-OLD-001', name: 'Withdrawn check', lifecycle: 'RETIRED', frameworkMappings: [] }),
    ]);
    renderWithProviders(<PlatformAiPolicyStudio />);

    const live = (await screen.findByText('Agent has no guardrail')).closest('tr')!;
    expect(live).toHaveTextContent('Live');
    expect(live).toHaveTextContent('2.0.0');
    expect(live).toHaveTextContent('2 versions');
    expect(screen.getByRole('img', { name: 'OWASP GenAI LLM Top 10 2026: LLM01' })).toBeInTheDocument();
    expect(screen.getByText('No private endpoint').closest('tr')).toHaveTextContent('Paused');
    expect(screen.getByText('Transport is not encrypted').closest('tr')).toHaveTextContent('Draft');
    expect(screen.getByText('Withdrawn check').closest('tr')).toHaveTextContent('Retired');
    expect(screen.getByRole('link', { name: 'Open policy: Agent has no guardrail' })).toHaveAttribute('href', '/platform/ai-policies/AGCF-AGT-003');

    fireEvent.change(screen.getByLabelText('Status'), { target: { value: 'PAUSED' } });
    expect(screen.getByText('1 of 4 policies')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Framework control'), { target: { value: 'LLM01' } });
    expect(screen.getByText(/No policies match the selected filters/)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' })[0]);
    expect(screen.getByText('4 of 4 policies')).toBeInTheDocument();
  });

  it('shows a catalog load failure with Retry, and an empty catalog as empty', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockRejectedValueOnce(new Error('down')).mockResolvedValueOnce([]);
    renderWithProviders(<PlatformAiPolicyStudio />);
    expect(await screen.findByText('The policy catalog could not be loaded.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('No policies are in the catalog.')).toBeInTheDocument();
  });
});
