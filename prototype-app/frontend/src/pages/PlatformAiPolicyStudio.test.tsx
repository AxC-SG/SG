import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, type PlatformCbomRule } from '../api/client';
import { buildCatalogPolicy } from '../features/ai-security/catalogPolicy.testdata';
import { renderWithProviders } from '../test/test-utils';
import { PlatformAiPolicyStudio } from './PlatformAiPolicyStudio';

const WEAK: PlatformCbomRule = { id: 'CBOM-WEAK-KEY', title: 'Key size below the minimum', severity: 'HIGH', category: 'KEY_MANAGEMENT', paused: false, lastChange: null };
const UNPROTECTED: PlatformCbomRule = { ...WEAK, id: 'CBOM-UNPROTECTED', title: 'Private key is not protected', severity: 'MEDIUM' };
const EXPIRED: PlatformCbomRule = { id: 'CBOM-CERT-EXPIRED', title: 'Certificate has expired', severity: 'HIGH', category: 'CERTIFICATES', paused: true,
  lastChange: { ruleId: 'CBOM-CERT-EXPIRED', paused: true, reason: 'Wrong dates', changedBy: 'owner', changedAt: '2026-12-20T00:00:00Z' } };

describe('PlatformAiPolicyStudio', () => {
  beforeEach(() => { vi.spyOn(api, 'listPlatformCbomRules').mockResolvedValue([WEAK, UNPROTECTED, EXPIRED]); });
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
    expect(screen.getByRole('button', { name: '1 Live' })).toBeInTheDocument();
    expect(screen.getByText('Withdrawn check').closest('tr')).toHaveTextContent('Retired');
    expect(screen.getByRole('link', { name: 'Agent has no guardrail' })).toHaveAttribute('href', '/platform/ai-policies/AGCF-AGT-003');

    fireEvent.click(screen.getByRole('button', { name: '1 Paused' }));
    expect(screen.getByText('1 of 4 policies')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '1 Paused' })).toHaveAttribute('aria-pressed', 'true');
    fireEvent.change(screen.getByLabelText('Framework control'), { target: { value: 'LLM01' } });
    expect(screen.getByText(/No policies match the selected filters/)).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' })[0]);
    expect(screen.getByText('4 of 4 policies')).toBeInTheDocument();
  });

  it('pauses and resumes the selected policies together, each only where it applies', async () => {
    const agent = buildCatalogPolicy();
    const model = buildCatalogPolicy({ policyId: 'AGCF-MDL-001', name: 'Model is public', severity: 'CRITICAL' });
    const draft = buildCatalogPolicy({ policyId: 'AGCF-DAT-013', name: 'Transport is not encrypted', lifecycle: 'DRAFT', paused: true,
      updatedBy: 'owner@example.test', changeReason: 'Not ready' });
    const retired = buildCatalogPolicy({ policyId: 'AGCF-OLD-001', name: 'Withdrawn check', lifecycle: 'RETIRED' });
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([agent, model, draft, retired]);
    const save = vi.spyOn(api, 'setPlatformAiGridPoliciesPaused').mockRejectedValueOnce(new Error('down')).mockResolvedValue([]);
    renderWithProviders(<PlatformAiPolicyStudio />);

    // Paused first, then by severity, withdrawn last. A paused draft shows and counts as both.
    const names = (await screen.findAllByRole('link')).map((link) => link.textContent);
    expect(names).toEqual(['Transport is not encrypted', 'Model is public', 'Agent has no guardrail', 'Withdrawn check']);
    expect(screen.getByText('Transport is not encrypted').closest('tr')).toHaveTextContent(/DraftPausedPaused by owner@example.test.*Not ready/);
    expect(screen.getByRole('button', { name: '1 Paused' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '1 Draft' })).toBeInTheDocument();

    expect(screen.getByRole('button', { name: 'Pause' })).toBeDisabled();
    expect(screen.getByLabelText('Select Withdrawn check')).toBeDisabled();
    fireEvent.click(screen.getByLabelText('Select all listed policies'));
    expect(screen.getByText('3 policies selected')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Resume 1' })).toBeEnabled();
    fireEvent.click(screen.getByRole('button', { name: 'Pause 2' }));

    const pauseSelected = () => {
      const dialog = within(screen.getByRole('dialog', { name: 'Pause 2 policies for every tenant?' }));
      expect(dialog.getAllByRole('listitem').map((item) => item.textContent)).toEqual(['Model is publicCRITICAL', 'Agent has no guardrailHIGH']);
      expect(dialog.getByRole('button', { name: 'Pause 2 policies' })).toBeDisabled();
      fireEvent.change(dialog.getByLabelText('Reason'), { target: { value: ' Wrong findings ' } });
      fireEvent.click(dialog.getByRole('button', { name: 'Pause 2 policies' }));
    };
    pauseSelected();
    expect(await screen.findByText('2 policies could not be paused. Nothing was changed.')).toBeInTheDocument();
    expect(screen.getByText('3 policies selected')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Pause 2' }));
    pauseSelected();
    expect(await screen.findByText(/2 policies are paused/)).toBeInTheDocument();
    expect(save).toHaveBeenLastCalledWith(['AGCF-MDL-001', 'AGCF-AGT-003'], true, 'Wrong findings');
    expect(screen.getByText('Select policies to pause or resume them.')).toBeInTheDocument();
  });

  it('keeps the filters in the address and drops the selection when they change', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([
      buildCatalogPolicy(), buildCatalogPolicy({ policyId: 'AGCF-MDL-001', name: 'Model is public', severity: 'CRITICAL' }),
    ]);
    renderWithProviders(<PlatformAiPolicyStudio />, { route: '/platform/ai-policies?severity=HIGH' });
    fireEvent.click(await screen.findByLabelText('Select Agent has no guardrail'));
    expect(screen.queryByText('Model is public')).not.toBeInTheDocument();
    expect(screen.getByText('1 policy selected')).toBeInTheDocument();
    expect(screen.getByLabelText('Severity')).toHaveValue('HIGH');
    fireEvent.change(screen.getByLabelText('Severity'), { target: { value: '' } });
    expect(screen.getByText('Model is public')).toBeInTheDocument();
    expect(screen.getByLabelText('Select Agent has no guardrail')).not.toBeChecked();
  });

  it('shows a catalog load failure with Retry, and an empty catalog as empty', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockRejectedValueOnce(new Error('down')).mockResolvedValueOnce([]);
    renderWithProviders(<PlatformAiPolicyStudio />);
    expect(await screen.findByText('The policies could not be loaded.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('There are no policies yet.')).toBeInTheDocument();
  });

  it('lists crypto rules on their own tab with the same filters, selection and pause', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([buildCatalogPolicy()]);
    const save = vi.spyOn(api, 'setPlatformCbomRulesPaused').mockResolvedValue([]);
    renderWithProviders(<PlatformAiPolicyStudio />, { route: '/platform/ai-policies?severity=HIGH' });

    expect(await screen.findByText('Agent has no guardrail')).toBeInTheDocument();
    expect(screen.queryByText('Certificate has expired')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Crypto Rules' }));
    expect(screen.getByRole('tab', { name: 'Crypto Rules' })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByText('3 of 3 rules')).toBeInTheDocument();
    expect(screen.queryByText('Agent has no guardrail')).not.toBeInTheDocument();
    expect(screen.getByText('Certificate has expired').closest('tr')).toHaveTextContent(/Paused by owner.*Wrong dates/);

    // A second click on a widget clears it again.
    fireEvent.click(screen.getByRole('button', { name: '1 Paused' }));
    expect(screen.getByText('1 of 3 rules')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '1 Paused' }));
    fireEvent.change(screen.getByLabelText('Category'), { target: { value: 'KEY_MANAGEMENT' } });
    expect(screen.getByText('2 of 3 rules')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.getByRole('tab', { name: 'Crypto Rules' })).toHaveAttribute('aria-selected', 'true');

    fireEvent.click(screen.getByLabelText('Select all listed rules'));
    expect(screen.getByRole('button', { name: 'Resume 1' })).toBeEnabled();
    fireEvent.click(screen.getByRole('button', { name: 'Pause 2' }));
    const pause = within(screen.getByRole('dialog', { name: 'Pause 2 rules for every tenant?' }));
    expect(pause.getByRole('button', { name: 'Pause 2 rules' })).toBeDisabled();
    fireEvent.change(pause.getByLabelText('Reason'), { target: { value: ' Too many wrong findings ' } });
    fireEvent.click(pause.getByRole('button', { name: 'Pause 2 rules' }));
    expect(await screen.findByText(/2 rules are paused/)).toBeInTheDocument();
    expect(save).toHaveBeenCalledWith(['CBOM-WEAK-KEY', 'CBOM-UNPROTECTED'], true, 'Too many wrong findings');

    save.mockRejectedValueOnce(new Error('down'));
    fireEvent.click(screen.getByLabelText('Select Certificate has expired'));
    fireEvent.click(screen.getByRole('button', { name: 'Resume 1' }));
    const resume = within(screen.getByRole('dialog', { name: 'Resume this rule for every tenant?' }));
    fireEvent.change(resume.getByLabelText('Reason'), { target: { value: 'Fixed' } });
    fireEvent.click(resume.getByRole('button', { name: 'Resume rule' }));
    expect(await screen.findByText('Certificate has expired could not be resumed. Nothing was changed.')).toBeInTheDocument();
  });

  it('opens the crypto rules from the address', async () => {
    const policies = vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([]);
    renderWithProviders(<PlatformAiPolicyStudio />, { route: '/platform/ai-policies?tab=crypto&status=PAUSED' });
    expect(await screen.findByText('1 of 3 rules')).toBeInTheDocument();
    expect(policies).not.toHaveBeenCalled();
  });
});
