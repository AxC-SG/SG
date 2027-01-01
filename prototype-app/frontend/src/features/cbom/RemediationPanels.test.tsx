import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import axe from 'axe-core';
import type React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, type CbomRuleConfiguration } from '../../api/client';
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
    expect(screen.getByRole('heading', { name: 'CBOM rule package' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Activate configuration' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Minimum rsa bits')).not.toBeInTheDocument();
    expect(preview).not.toHaveBeenCalled();
    expect(update).not.toHaveBeenCalled();
  });

  it('loads policy settings after retrying with an upgraded backend response', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration')
      .mockResolvedValueOnce({ ...RULES, disabledRuleIds: undefined } as unknown as CbomRuleConfiguration)
      .mockResolvedValue(RULES);
    renderAs(ADMIN, <CbomRulesPanel />);

    expect(await screen.findByRole('alert')).toHaveTextContent('The running backend needs an upgrade');
    fireEvent.click(screen.getByRole('button', { name: 'Retry rule configuration' }));
    expect(await screen.findByLabelText('Minimum rsa bits')).toBeInTheDocument();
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
    expect(screen.getByText('2.1.0').closest('li')).toHaveTextContent(/in use.*Adds provider spellings/);
    expect(screen.queryByText(/pin/i)).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Minimum rsa bits'), { target: { value: '3072' } });
    fireEvent.change(screen.getByLabelText('Reason for the change'), { target: { value: 'Raise baseline' } });
    const activate = screen.getByRole('button', { name: 'Activate configuration' });
    expect(activate).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Preview impact' }));
    expect(await screen.findByText(/weak-key findings 0 → 2/)).toBeInTheDocument();
    expect(screen.getByText(/minimumRsaBits 2048 → 3072/)).toBeInTheDocument();
    expect(preview).toHaveBeenCalledWith(expect.objectContaining({ parameters: { minimumRsaBits: 3072 } }));
    fireEvent.change(screen.getByLabelText('Minimum rsa bits'), { target: { value: '4096' } });
    expect(activate).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Preview impact' }));
    await waitFor(() => expect(activate).not.toBeDisabled());
    fireEvent.click(activate);
    await waitFor(() => expect(update).toHaveBeenCalledWith(expect.objectContaining({
      parameters: { minimumRsaBits: 4096 }, disabledRuleIds: [], reason: 'Raise baseline',
    })));
  });

  it('shows the saved switches right after activating, not the ones from before', async () => {
    const saved = { ...RULES, disabledRuleIds: ['CBOM-WEAK-KEY'] };
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValueOnce(RULES).mockImplementation(() => new Promise(() => {}));
    vi.spyOn(api, 'previewCbomRuleConfiguration').mockResolvedValue({
      activeComponents: 9, projectedWeakKeyFindings: 0, projectedExpiringCertificateFindings: 0, safetyBounds: [],
      changedParameters: {}, currentWeakKeyFindings: 0, currentExpiringCertificateFindings: 0,
      rulesTurnedOff: ['CBOM-WEAK-KEY'], rulesTurnedOn: [], findingsToDefer: 3,
    });
    vi.spyOn(api, 'updateCbomRuleConfiguration').mockResolvedValue(saved);
    renderAs(ADMIN, <CbomRulesPanel />);

    fireEvent.click(await screen.findByLabelText('Run Key size below the minimum'));
    fireEvent.change(screen.getByLabelText('Reason for the change'), { target: { value: 'Tracked elsewhere' } });
    fireEvent.click(screen.getByRole('button', { name: 'Preview impact' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Activate configuration' })).not.toBeDisabled());
    fireEvent.click(screen.getByRole('button', { name: 'Activate configuration' }));

    await waitFor(() => expect(screen.getByLabelText('Reason for the change')).toHaveValue(''));
    expect(screen.getByLabelText('Run Key size below the minimum')).not.toBeChecked();
  });

  it('lets a tenant admin switch any rule off after a preview of what is deferred', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValue(RULES);
    const preview = vi.spyOn(api, 'previewCbomRuleConfiguration').mockResolvedValue({
      activeComponents: 9, projectedWeakKeyFindings: 0, projectedExpiringCertificateFindings: 0, safetyBounds: [],
      changedParameters: {}, currentWeakKeyFindings: 0, currentExpiringCertificateFindings: 0,
      rulesTurnedOff: ['CBOM-WEAK-KEY'], rulesTurnedOn: [], findingsToDefer: 3,
    });
    const update = vi.spyOn(api, 'updateCbomRuleConfiguration').mockResolvedValue(RULES);
    renderAs(ADMIN, <CbomRulesPanel />);

    const table = (await screen.findByRole('heading', { name: 'Rules in this package (2)' })).closest('section') as HTMLElement;
    const toggle = within(table).getByLabelText('Run Key size below the minimum');
    expect(toggle).toBeChecked();
    fireEvent.click(screen.getByRole('button', { name: 'Preview impact' }));
    await waitFor(() => expect(preview).toHaveBeenCalledTimes(1));
    fireEvent.click(toggle);
    expect(toggle).not.toBeChecked();
    fireEvent.change(screen.getByLabelText('Reason for the change'), { target: { value: 'Usage is tracked elsewhere' } });
    const activate = screen.getByRole('button', { name: 'Activate configuration' });
    expect(activate).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Preview impact' }));
    await waitFor(() => expect(preview).toHaveBeenLastCalledWith(expect.objectContaining({ disabledRuleIds: ['CBOM-WEAK-KEY'] })));
    expect(await screen.findByText(/3 open\s+findings are deferred, not marked as fixed/)).toBeInTheDocument();
    await waitFor(() => expect(activate).not.toBeDisabled());
    fireEvent.click(activate);
    await waitFor(() => expect(update).toHaveBeenCalledWith(expect.objectContaining({ disabledRuleIds: ['CBOM-WEAK-KEY'] })));
  });

  it('shows rule configuration read-only to non-administrators', async () => {
    vi.spyOn(api, 'getCbomRuleConfiguration').mockResolvedValue(RULES);
    renderAs(AUDITOR, <CbomRulesPanel />);
    expect(await screen.findByText('Only a tenant administrator can change the rule configuration.')).toBeInTheDocument();
    const table = screen.getByRole('heading', { name: 'Rules in this package (2)' }).closest('section') as HTMLElement;
    expect(within(table).getByText('Key size below the minimum')).toBeInTheDocument();
    expect(within(table).getByText('CBOM-WEAK-KEY v2')).toBeInTheDocument();
    expect(within(table).getByRole('columnheader', { name: 'Frameworks' })).toBeInTheDocument();
    expect(within(table).getByText('CBOM-WEAK-KEY v2').closest('tr')).toHaveTextContent('NIST: Not acceptedNSA: Depends on use');
    expect(within(table).getByLabelText('Run Cryptographic material usage is not documented')).toBeDisabled();
    expect(within(table).getByText('An RSA key is shorter than 2048 bits.')).toBeInTheDocument();
    expect(within(table).getByText('6')).toBeInTheDocument();
    expect(within(table).getByText('Paused by the platform').closest('tr')).toHaveTextContent('CBOM-MISSING-USAGE');
    expect(screen.getByLabelText('Minimum rsa bits')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Activate configuration' })).not.toBeInTheDocument();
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
