import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import axe from 'axe-core';
import type React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, type CbomRuleConfiguration, type CbomRuleImpactPreview } from '../../api/client';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { CampaignLinkedFindings } from '../campaigns/CampaignLinkedFindings';
import { CbomRulesPanel } from './CbomRulesPanel';
import { CryptoRemediationPanel } from './CryptoRemediationPanel';
import type { CryptoEffectiveness, CryptoRemediationQueue } from './types';

const ADMIN: ActorContext = { creator: false, principal: 'admin@example.com', userId: 'admin-1', tenantId: 't-1', tenantName: 'Acme', roles: ['ROLE_TENANT_ADMIN'] };
const AUDITOR: ActorContext = { ...ADMIN, roles: ['ROLE_READ_ONLY_AUDITOR'] };

function renderAs(actor: ActorContext, element: React.ReactElement) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter><ActorContextState.Provider value={actor}>{element}</ActorContextState.Provider></MemoryRouter>
    </QueryClientProvider>,
  );
}

const QUEUE: CryptoRemediationQueue = {
  observedAt: '2026-11-03T00:00:00Z',
  verificationQueue: [{ findingId: 'f-1', displayId: 'F-1', title: 'RSA key too small', severity: 'HIGH', status: 'OPEN', assigneeName: null,
    ownership: { objectId: 'f-1', ownerTeamId: 't-1', ownerTeamName: 'Crypto Platform',
      ownershipStatus: 'OWNED', sourceKind: 'SERVICENOW', resolvedAt: null },
    dueAt: null, workflowSubstate: 'VERIFICATION_REQUESTED', verificationStatus: 'REQUESTED', targetState: 'RSA-3072',
    verificationRequestedAt: '2026-11-02T00:00:00Z', overdue: false }],
  overdue: [{ findingId: 'f-2', displayId: 'F-2', title: 'TLS 1.0 enabled', severity: 'CRITICAL', status: 'OPEN', assigneeName: 'bob',
    ownership: { objectId: 'f-2', ownerTeamId: null, ownerTeamName: null,
      ownershipStatus: null, sourceKind: null, resolvedAt: null },
    dueAt: '2026-10-01T00:00:00Z', workflowSubstate: null, verificationStatus: 'NOT_REQUIRED', targetState: null,
    verificationRequestedAt: null, overdue: true }],
  slaBySeverity: [{ severity: 'CRITICAL', open: 1, overdue: 1, dueWithin7Days: 0, unassigned: 0, unowned: 1 }],
};
const EFFECTIVENESS: CryptoEffectiveness = {
  days: 90, from: '2026-08-05', to: '2026-11-03', opened: 10, closed: 4, verifiedClosures: 3, reopened: 1, verificationsAccepted: 3,
  verificationsRejected: 1, verificationAcceptanceRate: 0.75, closuresByReason: { VERIFIED_REASSESSMENT: 3 },
  bySeverity: [{ severity: 'HIGH', closed: 4, meanDaysToClose: 12.5, closedWithinSla: 0.5 }],
};
const RULES: CbomRuleConfiguration = {
  packageId: 'scoutgrid-baseline', parameters: { minimumRsaBits: 2048 }, version: 1, updatedBy: 'system', effectiveVersion: '2.1.0',
  versions: [{ version: '2.1.0', releasedAt: '2026-11-01T00:00:00Z', releaseNotes: 'Adds provider spellings.' },
    { version: '2.0.0', releasedAt: '2026-10-01T00:00:00Z', releaseNotes: 'First version.' }],
  history: [{ id: 'h-1', action: 'ROLLOUT_UPGRADE', fromVersion: '2.0.0', toVersion: '2.1.0', actor: 'system',
    reason: 'Adds provider spellings.', impactJson: null, createdAt: '2026-11-01T00:00:00Z' }],
  rules: [
    { id: 'CBOM-WEAK-KEY', version: 2, mode: 'mandatory', title: 'Key size below the minimum', severity: 'HIGH', category: 'KEY_MANAGEMENT',
      condition: 'An RSA key is shorter than 2048 bits.', recommendation: 'Rotate to RSA-2048 or stronger.', openFindings: 0, enabled: true, paused: false,
      frameworks: [{ frameworkId: 'NIST-IR-8547', name: 'NIST', title: 'NIST IR 8547', result: 'NOT_ACCEPTED', reason: 'Below 112 bits' },
        { frameworkId: 'CNSA-2.0', name: 'NSA', title: 'CNSA 2.0', result: 'CONDITIONAL' }] },
    { id: 'CBOM-MISSING-USAGE', version: 2, mode: 'optional', title: 'Cryptographic material usage is not documented', severity: 'LOW',
      category: 'COMPLETENESS', condition: 'A key does not declare where it is used.', recommendation: 'Document consuming systems.', openFindings: 6,
      enabled: true, paused: true },
  ],
  disabledRuleIds: [],
};

const IMPACT: CbomRuleImpactPreview = {
  activeComponents: 9, projectedWeakKeyFindings: 0, projectedExpiringCertificateFindings: 0, safetyBounds: [],
  changedParameters: {}, currentWeakKeyFindings: 0, currentExpiringCertificateFindings: 0,
  rulesTurnedOff: ['CBOM-WEAK-KEY'], rulesTurnedOn: [], findingsToDefer: 3,
};

describe('crypto remediation panels', () => {
  afterEach(() => { vi.restoreAllMocks(); });

  it('shows queues, SLA and effectiveness and creates a campaign from selected findings', async () => {
    vi.spyOn(api, 'getCryptoRemediationQueue').mockResolvedValue(QUEUE);
    vi.spyOn(api, 'getCryptoRemediationEffectiveness').mockResolvedValue(EFFECTIVENESS);
    const create = vi.spyOn(api, 'createCampaignFromFindings').mockResolvedValue({ summary: { id: 'c-1', name: 'Q1 crypto' } });
    const { container } = renderAs(ADMIN, <CryptoRemediationPanel canManage />);

    expect(await screen.findByText('Awaiting verification (1)')).toBeInTheDocument();
    expect(screen.getByText('RSA-3072')).toBeInTheDocument();
    // Owner team is separate from the workflow assignee; a row with no owner team reads Unowned.
    expect(screen.getByText('Crypto Platform')).toBeInTheDocument();
    expect(screen.getAllByText('Unowned').length).toBeGreaterThan(0);
    expect(screen.getAllByRole('columnheader', { name: 'Owner team' })).toHaveLength(2);
    expect(screen.getByText(/\(overdue\)/)).toBeInTheDocument();
    expect(await screen.findByText(/75% \(3 accepted, 1 rejected\)/)).toBeInTheDocument();
    const audit = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } });
    expect(audit.violations.map((v) => v.id)).toEqual([]);

    fireEvent.click(screen.getByLabelText('Select F-1'));
    fireEvent.click(screen.getByLabelText('Select F-2'));
    fireEvent.click(screen.getByRole('button', { name: 'Create campaign from 2 selected' }));
    const dialog = screen.getByRole('dialog', { name: 'Create remediation campaign' });
    fireEvent.change(within(dialog).getByLabelText('Campaign name'), { target: { value: 'Q1 crypto' } });
    // Phase 0B §4.12: the dialog offers no free-text owner or assignee.
    expect(within(dialog).queryByLabelText(/Owner group/)).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText(/Assign to/)).not.toBeInTheDocument();
    fireEvent.change(within(dialog).getByLabelText('Due date (optional)'), { target: { value: '2027-01-31' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create campaign' }));
    await waitFor(() => expect(create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'Q1 crypto', findingIds: ['f-1', 'f-2'], dueAt: '2027-01-31T23:59:59.000Z',
    })));
    expect(create.mock.calls[0][0]).not.toHaveProperty('ownerGroup');
    expect(await screen.findByRole('link', { name: 'Q1 crypto' })).toHaveAttribute('href', '/vuln-repo/campaigns/c-1');
  });

  it.each([undefined, null, 'invalid', {}])('keeps incompatible rule responses from crashing or enabling writes (%j)', async (disabledRuleIds) => {
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValue({ ...RULES, disabledRuleIds } as unknown as CbomRuleConfiguration);
    const preview = vi.spyOn(api, 'previewCbomRuleConfiguration');
    const update = vi.spyOn(api, 'updateCbomRuleConfiguration');
    renderAs(ADMIN, <CbomRulesPanel />);

    expect(await screen.findByRole('alert')).toHaveTextContent('The running backend needs an upgrade');
    expect(screen.queryByRole('region', { name: 'CBOM rules' })).toHaveTextContent('Your saved settings have not been changed.');
    expect(screen.queryByRole('button', { name: 'Activate thresholds' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Minimum RSA key size (bits)')).not.toBeInTheDocument();
    expect(preview).not.toHaveBeenCalled();
    expect(update).not.toHaveBeenCalled();
  });

  it('loads policy settings after retrying with an upgraded backend response', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration')
      .mockResolvedValueOnce({ ...RULES, disabledRuleIds: undefined } as unknown as CbomRuleConfiguration)
      .mockResolvedValue(RULES);
    renderAs(ADMIN, <CbomRulesPanel />);

    expect(await screen.findByRole('alert')).toHaveTextContent('The running backend needs an upgrade');
    fireEvent.click(screen.getByRole('button', { name: 'Retry rules' }));
    expect(await screen.findByLabelText('Minimum RSA key size (bits)')).toBeInTheDocument();
    expect(screen.queryByText(/The running backend needs an upgrade/)).not.toBeInTheDocument();
  });

  it('requires an impact preview of the exact draft before a tenant admin can activate rules', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValue(RULES);
    const preview = vi.spyOn(api, 'previewCbomRuleConfiguration').mockResolvedValue({
      activeComponents: 9, projectedWeakKeyFindings: 2, projectedExpiringCertificateFindings: 1, safetyBounds: ['minimumRsaBits=2048..16384'],
      changedParameters: { minimumRsaBits: [2048, 3072] }, currentWeakKeyFindings: 0, currentExpiringCertificateFindings: 1,
      rulesTurnedOff: [], rulesTurnedOn: [], findingsToDefer: 0,
    });
    const update = vi.spyOn(api, 'updateCbomRuleConfiguration').mockResolvedValue(RULES);
    renderAs(ADMIN, <CbomRulesPanel />);

    expect(await screen.findByText('Updated to 2.1.0')).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'Release notes' })).getByText('2.1.0').closest('li')).toHaveTextContent(/in use.*Adds provider spellings/);
    expect(screen.queryByText(/pin/i)).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Minimum RSA key size (bits)'), { target: { value: '3072' } });
    fireEvent.change(screen.getByLabelText('Reason for the change'), { target: { value: 'Raise baseline' } });
    const activate = screen.getByRole('button', { name: 'Activate thresholds' });
    expect(activate).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Preview impact' }));
    expect(await screen.findByText(/weak-key findings 0 → 2/)).toBeInTheDocument();
    expect(screen.getByText(/minimumRsaBits 2048 → 3072/)).toBeInTheDocument();
    expect(preview).toHaveBeenCalledWith(expect.objectContaining({ parameters: { minimumRsaBits: 3072 } }));
    fireEvent.change(screen.getByLabelText('Minimum RSA key size (bits)'), { target: { value: '4096' } });
    expect(activate).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Preview impact' }));
    await waitFor(() => expect(activate).not.toBeDisabled());
    fireEvent.click(activate);
    await waitFor(() => expect(update).toHaveBeenCalledWith(expect.objectContaining({
      parameters: { minimumRsaBits: 4096 }, disabledRuleIds: [], reason: 'Raise baseline',
    })));
  });

  it('turns a rule off after showing the impact and taking a reason, and shows the saved switch', async () => {
    const saved = { ...RULES, disabledRuleIds: ['CBOM-WEAK-KEY'] };
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValueOnce(RULES).mockImplementation(() => new Promise(() => {}));
    const preview = vi.spyOn(api, 'previewCbomRuleConfiguration').mockResolvedValue(IMPACT);
    const update = vi.spyOn(api, 'updateCbomRuleConfiguration').mockResolvedValue(saved);
    renderAs(ADMIN, <CbomRulesPanel />);

    // An unsaved threshold never travels with a rule switch.
    fireEvent.change(await screen.findByLabelText('Minimum RSA key size (bits)'), { target: { value: '4096' } });
    const toggle = screen.getByLabelText('Key size below the minimum enabled');
    expect(toggle).toBeChecked();
    fireEvent.click(toggle);
    const dialog = screen.getByRole('dialog', { name: 'Turn this rule off?' });
    expect(await within(dialog).findByText(/3 open\s+findings are deferred, not marked as fixed/)).toBeInTheDocument();
    expect(preview).toHaveBeenCalledWith(expect.objectContaining({ parameters: { minimumRsaBits: 2048 }, disabledRuleIds: ['CBOM-WEAK-KEY'] }));
    const confirm = within(dialog).getByRole('button', { name: 'Turn off' });
    expect(confirm).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText('Reason'), { target: { value: 'Tracked elsewhere' } });
    fireEvent.click(confirm);

    await waitFor(() => expect(update).toHaveBeenCalledWith({ parameters: { minimumRsaBits: 2048 }, disabledRuleIds: ['CBOM-WEAK-KEY'], reason: 'Tracked elsewhere' }));
    expect(await screen.findByText(/Key size below the minimum is off/)).toBeInTheDocument();
    expect(screen.getByLabelText('Key size below the minimum enabled')).not.toBeChecked();
    expect(screen.getByLabelText('Minimum RSA key size (bits)')).toHaveValue(4096);
  });

  it('turns several selected rules on or off in one change, only those in sight', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValue({ ...RULES, disabledRuleIds: ['CBOM-WEAK-KEY', 'CBOM-MISSING-USAGE'] });
    vi.spyOn(api, 'previewCbomRuleConfiguration').mockResolvedValue({ ...IMPACT, rulesTurnedOff: [], rulesTurnedOn: ['CBOM-WEAK-KEY', 'CBOM-MISSING-USAGE'] });
    const update = vi.spyOn(api, 'updateCbomRuleConfiguration').mockRejectedValue(new Error('Changed by someone else.'));
    renderAs(ADMIN, <CbomRulesPanel />);

    fireEvent.click(await screen.findByLabelText('Select all visible rules'));
    expect(screen.getByRole('button', { name: 'Turn off' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'High' }));
    expect(screen.getByRole('button', { name: 'Turn on 1' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    fireEvent.click(screen.getByRole('button', { name: 'Turn on 2' }));
    const dialog = screen.getByRole('dialog', { name: 'Turn 2 rules on?' });
    fireEvent.change(within(dialog).getByLabelText('Reason'), { target: { value: 'Needed again' } });
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Turn on 2 rules' })).not.toBeDisabled());
    fireEvent.click(within(dialog).getByRole('button', { name: 'Turn on 2 rules' }));
    await waitFor(() => expect(update).toHaveBeenCalledWith(expect.objectContaining({ disabledRuleIds: [] })));
    expect(await screen.findByRole('alert')).toHaveTextContent('2 rules could not be turned on: Changed by someone else.');
  });

  it('does not allow a switch whose impact is unknown', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValue(RULES);
    const preview = vi.spyOn(api, 'previewCbomRuleConfiguration').mockRejectedValueOnce(new Error('down')).mockResolvedValue(IMPACT);
    renderAs(ADMIN, <CbomRulesPanel />);
    fireEvent.click(await screen.findByLabelText('Key size below the minimum enabled'));
    const dialog = screen.getByRole('dialog', { name: 'Turn this rule off?' });
    fireEvent.change(within(dialog).getByLabelText('Reason'), { target: { value: 'Tracked elsewhere' } });
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('The impact could not be calculated');
    expect(within(dialog).getByRole('button', { name: 'Turn off' })).toBeDisabled();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Turn off' })).not.toBeDisabled());
    expect(preview).toHaveBeenCalledTimes(2);
  });

  it('filters rules by search', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValue(RULES);
    renderAs(ADMIN, <CbomRulesPanel />);
    fireEvent.change(await screen.findByLabelText('Search rules'), { target: { value: 'missing-usage' } });
    expect(screen.queryByRole('button', { name: 'Key size below the minimum' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cryptographic material usage is not documented' })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Search rules'), { target: { value: 'nothing' } });
    expect(screen.getByText('No rules match the current filters.')).toBeInTheDocument();
  });

  it('shows rules, their details and thresholds read-only to non-administrators', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValue(RULES);
    const { container } = renderAs(AUDITOR, <CbomRulesPanel />);
    expect(await screen.findByText('Only a tenant administrator can change rules and thresholds.')).toBeInTheDocument();
    const table = screen.getByRole('region', { name: 'CBOM rules' });
    expect(within(table).getByText('CBOM-WEAK-KEY v2').closest('tr')).toHaveTextContent('NIST Not acceptedNSA Depends on use');
    expect(within(table).getByLabelText('Cryptographic material usage is not documented enabled')).toBeDisabled();
    expect(within(table).getByText('6')).toBeInTheDocument();
    expect(within(table).getByText(/Paused by the platform/).closest('tr')).toHaveTextContent('CBOM-MISSING-USAGE');

    const name = within(table).getByRole('button', { name: 'Key size below the minimum' });
    expect(name).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(name);
    expect(name).toHaveAttribute('aria-expanded', 'true');
    expect(within(table).getByText('An RSA key is shorter than 2048 bits.')).toBeInTheDocument();
    expect(within(table).getByText('Rotate to RSA-2048 or stronger.')).toBeInTheDocument();
    expect(within(table).getByText('Not accepted: Below 112 bits')).toBeInTheDocument();
    const audit = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } });
    expect(audit.violations.map((violation) => violation.id)).toEqual([]);

    expect(screen.getByLabelText('Minimum RSA key size (bits)')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Activate thresholds' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument();
  });

  it('lists findings linked to a campaign and stays hidden when there are none', async () => {
    const list = vi.spyOn(api, 'listCampaignMembers').mockResolvedValueOnce({ nextCursor: null, items: [{
      findingId: 'f-1', displayId: 'F-1', title: 'RSA key too small', findingKind: 'CRYPTO', severity: 'HIGH', findingStatus: 'OPEN',
      closedReason: null, outcome: 'OPEN', suppressedUntil: null, dueAt: '2027-01-31T00:00:00Z', assetId: null, assetName: null,
      addedAt: '2026-11-03T00:00:00Z', addedBy: 'analyst', addSource: 'CREATE',
      ownerAtAdd: { teamId: null, teamName: null, status: 'UNOWNED', assignmentId: null },
      currentOwnership: { objectId: 'f-1', ownerTeamId: null,
        ownerTeamName: null, ownershipStatus: null, sourceKind: null, resolvedAt: null },
      ownershipChanged: false, campaignExceptionStatus: null,
    }] });
    renderAs(ADMIN, <CampaignLinkedFindings campaignId="c-1" />);
    expect(await screen.findByText('Linked findings (1, 1 open)')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'F-1' })).toHaveAttribute('href', '/findings/F-1');
    expect(screen.getByText('Unowned')).toBeInTheDocument();
    expect(list).toHaveBeenCalledWith('c-1', { limit: 200, includeHidden: true });
  });
});
