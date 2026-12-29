import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, type PlatformCbomRule } from '../api/client';
import { buildCatalogPolicy } from '../features/ai-security/catalogPolicy.testdata';
import { renderWithProviders } from '../test/test-utils';
import { PlatformAiPolicyStudio } from './PlatformAiPolicyStudio';

const WEAK: PlatformCbomRule = { id: 'CBOM-WEAK-KEY', title: 'Key size below the minimum', severity: 'HIGH', category: 'KEY_MANAGEMENT', paused: false, lastChange: null };
const EXPIRED: PlatformCbomRule = { id: 'CBOM-CERT-EXPIRED', title: 'Certificate has expired', severity: 'HIGH', category: 'CERTIFICATES', paused: true,
  lastChange: { ruleId: 'CBOM-CERT-EXPIRED', paused: true, reason: 'Wrong dates', changedBy: 'owner', changedAt: '2026-12-20T00:00:00Z' } };

describe('PlatformAiPolicyStudio', () => {
  beforeEach(() => { vi.spyOn(api, 'listPlatformCbomRules').mockResolvedValue([WEAK, EXPIRED]); });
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

  it('pauses and resumes a crypto rule for every tenant only with a reason', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([]);
    const save = vi.spyOn(api, 'setPlatformCbomRulePaused').mockResolvedValueOnce({ ...WEAK, paused: true }).mockRejectedValueOnce(new Error('down'));
    renderWithProviders(<PlatformAiPolicyStudio />);

    expect(await screen.findByText('1 of 2 paused')).toBeInTheDocument();
    expect(screen.getByText('Certificate has expired').closest('tr')).toHaveTextContent(/Paused by owner.*Wrong dates/);
    fireEvent.click(screen.getByRole('button', { name: 'Pause Key size below the minimum' }));
    const pause = within(screen.getByRole('dialog', { name: 'Pause this rule for every tenant?' }));
    expect(pause.getByRole('button', { name: 'Pause rule' })).toBeDisabled();
    fireEvent.change(pause.getByLabelText('Reason'), { target: { value: ' Too many wrong findings ' } });
    fireEvent.click(pause.getByRole('button', { name: 'Pause rule' }));
    await waitFor(() => expect(save).toHaveBeenCalledWith('CBOM-WEAK-KEY', true, 'Too many wrong findings'));
    expect(await screen.findByText(/Key size below the minimum is paused/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Resume Certificate has expired' }));
    const resume = within(screen.getByRole('dialog', { name: 'Resume this rule for every tenant?' }));
    fireEvent.change(resume.getByLabelText('Reason'), { target: { value: 'Fixed' } });
    fireEvent.click(resume.getByRole('button', { name: 'Resume rule' }));
    expect(await screen.findByText('Certificate has expired could not be resumed. Its previous state is unchanged.')).toBeInTheDocument();
    expect(save).toHaveBeenLastCalledWith('CBOM-CERT-EXPIRED', false, 'Fixed');
  });
});
