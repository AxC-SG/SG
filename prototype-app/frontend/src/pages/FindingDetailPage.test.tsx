import { packageIntelligence } from '../features/package-intelligence/api';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import * as apiClient from '../api/client';
import { ApiError, api } from '../api/client';
import { cveWorkbenchApi } from '../features/cve-workbench/api';
import type { Finding } from '../features/findings/types';
import { renderWithProviders } from '../test/test-utils';
import { fixIntelligenceApi } from '../features/fix-intelligence/api';
import { ActorContextState } from '../features/auth/context';
import type { ActorContext } from '../features/auth/types';
import { FindingDetailPage } from './FindingDetailPage';

const ANALYST: ActorContext = {
  creator: false,
  principal: 'analyst@example.com',
  userId: 'user-1',
  tenantId: 'tenant-1',
  tenantName: 'Acme Security',
  roles: ['ROLE_SECURITY_ANALYST'],
};

const TENANT_ADMIN: ActorContext = {
  ...ANALYST,
  principal: 'admin@example.com',
  userId: 'admin-1',
  roles: ['ROLE_TENANT_ADMIN'],
};

const FINDING: Finding = {
  id: '11111111-1111-1111-1111-111111111111',
  displayId: 'F-001',
  componentId: 'cmp-1',
  assetName: 'web-prod-01',
  assetIdentifier: 'web-prod-01.example.com',
  assetType: 'HOST',
  packageName: 'openssl',
  packageVersion: '1.1.1k',
  vulnerabilityId: 'CVE-2026-1234',
  source: 'NVD',
  creationSource: 'AUTOMATIC',
  severity: 'CRITICAL',
  inKev: true,
  epss: 0.42,
  riskScore: 9.1,
  confidenceScore: 0.95,
  matchedBy: 'CPE',
  evidence: '{}',
  firstObservedAt: '2026-04-01T00:00:00Z',
  lastObservedAt: '2026-04-25T00:00:00Z',
  decisionState: 'AFFECTED',
  status: 'OPEN',
  updatedAt: '2026-04-25T00:00:00Z',
};

function renderWithFinding(finding: Finding, actor: ActorContext | null = ANALYST) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } }
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[{ pathname: '/findings/F-001', state: { finding } }]}>
        <ActorContextState.Provider value={actor}>
          <FindingDetailPage />
        </ActorContextState.Provider>
      </MemoryRouter>
    </QueryClientProvider>
  );
}

describe('FindingDetailPage', () => {
  // The assignee is always an application principal, so every render loads the principal picker.
  beforeEach(() => {
    vi.spyOn(api, 'listOwnershipPrincipals').mockResolvedValue([]);
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders the "Finding not available" panel when no finding state is passed', () => {
    renderWithProviders(<FindingDetailPage />);

    expect(screen.getByText('Finding not available')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Back to Findings/ })).toBeInTheDocument();
  });

  it('waits for application context before loading grouped remediation once', async () => {
    let resolveAssets!: (assets: Awaited<ReturnType<typeof api.listAssets>>) => void;
    vi.spyOn(api, 'listAssets').mockImplementation(() => new Promise(resolve => { resolveAssets = resolve; }));
    vi.spyOn(api, 'getBomComponentDetail').mockResolvedValue({componentId:'cmp-1',assetId:'app',packageName:'glob',version:'1.0',cves:[],isEol:false} as unknown as apiClient.BomComponentDetail);
    vi.spyOn(packageIntelligence, 'read').mockResolvedValue([]);
    const single = vi.spyOn(fixIntelligenceApi, 'context');
    const batch = vi.spyOn(fixIntelligenceApi, 'contextBatch').mockResolvedValue({cveId:null,assetId:'app',fixes:[]});
    renderWithFinding({...FINDING, assetType:'APPLICATION', scope:'APPLICATION_COMPONENT', exposures:[
      {componentId:'cmp-1',version:'1.0',purl:null,vulnerabilityId:'v1',externalId:'CVE-2026-1234',severity:'HIGH',state:'AFFECTED',lastEvaluatedAt:null},
      {componentId:'cmp-1',version:'1.0',purl:null,vulnerabilityId:'v2',externalId:'CVE-2026-5678',severity:'HIGH',state:'AFFECTED',lastEvaluatedAt:null},
    ]});
    await screen.findByText('Version / CVE exposures', {exact:true});
    expect(batch).not.toHaveBeenCalled();
    resolveAssets([{id:'app', name:FINDING.assetName, identifier:FINDING.assetIdentifier, type:'APPLICATION', businessCriticality:'MEDIUM', state:'ACTIVE'}]);
    await waitFor(() => expect(batch).toHaveBeenCalledExactlyOnceWith({cveIds:['CVE-2026-1234','CVE-2026-5678'],assetId:'app'}));
    expect(single).not.toHaveBeenCalled();
  });

  it('uses component intelligence and the full exposure list instead of a representative CVE panel for grouped findings', async () => {
    vi.spyOn(api,'listAssets').mockResolvedValue([]);
    vi.spyOn(api,'getBomComponentDetail').mockResolvedValue({componentId:'cmp-1',assetId:'app',packageName:'glob',version:'1.0',cves:[],isEol:false} as unknown as apiClient.BomComponentDetail);
    vi.spyOn(fixIntelligenceApi,'context').mockResolvedValue({cveId:null,assetId:null,fixes:[]});
    vi.spyOn(fixIntelligenceApi,'contextBatch').mockResolvedValue({cveId:null,assetId:null,fixes:[]});
    vi.spyOn(packageIntelligence,'read').mockResolvedValue([]);
    const cve=vi.spyOn(cveWorkbenchApi,'getCveDetail');
    const ai=vi.spyOn(cveWorkbenchApi,'getSavedAiSolution');
    renderWithFinding({...FINDING, scope:'APPLICATION_COMPONENT', exposures:[{componentId:'cmp-1',version:'1.0',purl:null,vulnerabilityId:'v1',externalId:'CVE-2026-1234',severity:'HIGH',state:'AFFECTED',lastEvaluatedAt:null}]});
    expect(await screen.findByText('Version / CVE exposures',{exact:true})).toBeInTheDocument();
    expect(screen.queryByText('Reference vulnerability',{exact:true})).not.toBeInTheDocument();
    expect(screen.queryByText('Vulnerability',{exact:true})).not.toBeInTheDocument();
    expect(cve).not.toHaveBeenCalled();expect(ai).not.toHaveBeenCalled();
    expect(await screen.findByRole('region',{name:'Remediation options'})).toBeInTheDocument();
  });

  it('renders core finding details when navigated with a finding in location state', async () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue({
      summary: {
        externalId: 'CVE-2026-1234',
        title: 'OpenSSL buffer overflow',
        description: 'A buffer overflow in openssl',
        severity: 'CRITICAL',
        cvssScore: 9.1,
        epssScore: 0.42,
        cweIds: 'CWE-119',
        source: 'NVD',
        inKev: true,
      },
      signals: {
        exploitAvailable: false,
        exploitReason: '',
        systemsImpacted: true,
        componentCount: 1,
        softwareCount: 1,
        assetCount: 1,
        patchAvailable: true,
        patchVersions: '1.1.1l',
      },
      investigations: [],
      assessments: [],
      matchedSoftware: [],
      vendorIntelligence: [],
    });
    vi.spyOn(cveWorkbenchApi, 'getSavedAiSolution').mockResolvedValue(null as never);
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'getRiskPolicy').mockResolvedValue({
      criticalThreshold: 9, highThreshold: 7,
      criticalSlaDays: 7, highSlaDays: 14, mediumSlaDays: 30, lowSlaDays: 60,
      assetCriticalSlaMultiplier: 0.5, assetHighSlaMultiplier: 0.75,
      assetMediumSlaMultiplier: 1, assetLowSlaMultiplier: 1.25,
      autoCloseEnabled: false, autoCloseAfterDays: 30, findingGenerationMode: 'AUTO',
      autoCloseRequiredConsecutiveMisses: 2,
      autoCloseNotObservedEnabled: true,
      autoCloseComponentRemovedEnabled: true,
      autoCloseAssetRetiredEnabled: true,
      autoCloseSourceDisabledEnabled: false,
      autoCloseDuplicateEnabled: true,
      autoCloseRunIntervalDays: 1,
      triageExploitabilityWeight: 1, triageBlastRadiusWeight: 1, triageEolRiskWeight: 1,
      triageSlaBreachWeight: 1, triageMissingOwnerBoost: 1, triagePatchGapBoost: 1,
    });

    renderWithFinding(FINDING);

    // The displayId is rendered in the topbar
    expect(screen.getByText('F-001')).toBeInTheDocument();
    // Status pill (text appears in both topbar and a status panel)
    expect(screen.getAllByText('Open').length).toBeGreaterThan(0);
    // Action buttons for OPEN findings
    expect(screen.getByRole('button', { name: /Create Incident/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Resolve/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Defer' })).toBeInTheDocument();
    // CVE ID surfaces from the finding
    expect(await screen.findByText(/CVE-2026-1234/)).toBeInTheDocument();
    expect(screen.getByText(/Last updated/i)).toBeInTheDocument();
  });

  it('shows a read-only explanation instead of workflow actions for an auditor', () => {
    renderWithFinding(FINDING, { ...ANALYST, roles: ['ROLE_READ_ONLY_AUDITOR'] });
    expect(screen.getByText('Read-only access: workflow actions are not available.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Create Incident/ })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: '← Back to Findings' })).toBeInTheDocument();
  });

  it('replaces upgrade guidance with removal and rotation for a malicious package', () => {
    renderWithFinding({ ...FINDING, vulnerabilityId: 'MAL-2026-1234', malicious: true, workflowSubstate: 'REMOVED_PENDING_ROTATION' });
    expect(screen.getByText('Remove, do not upgrade')).toBeInTheDocument();
    expect(screen.queryByText('Remediation options')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Confirm rotation and close' })).toBeDisabled();
  });

  it('shows Risk with the Findings Score rules that set it', () => {
    renderWithFinding({
      ...FINDING,
      riskScore: 9.5,
      riskReasons: [
        { option: 'VULNERABILITY.severity', operator: 'is', value: 'HIGH', actual: 'HIGH', points: 3, floor: null },
        { option: 'VULNERABILITY.isInKev', operator: '=', value: 'true', actual: true, points: 3, floor: null },
        { option: 'AI_CONTEXT.secretAccess', operator: '=', value: 'true', actual: true, points: 1.5, floor: null },
      ],
    });
    const reasons = screen.getByLabelText('Risk reasons');
    expect(screen.getByText('9.5/10 — Critical')).toBeInTheDocument();
    expect(within(reasons).getByText('Severity HIGH')).toBeInTheDocument();
    expect(within(reasons).getByText('Secret access')).toBeInTheDocument();
    expect(within(reasons).getByText('+1.5')).toBeInTheDocument();
    expect(screen.queryByText('Findings Score')).not.toBeInTheDocument();
  });

  it.each([[3, 'Low'], [4, 'Medium'], [7, 'High'], [9, 'Critical']])(
    'separates Critical vulnerability severity from risk %s/10 — %s', (score, band) => {
      renderWithFinding({ ...FINDING, riskScore: score as number, severity: 'CRITICAL' });
      expect(screen.getByText(`${Number(score).toFixed(1)}/10 — ${band}`)).toBeVisible();
      const severityRow = screen.getByText('Vulnerability severity').parentElement!;
      expect(within(severityRow).getByText('CRITICAL')).toBeVisible();
      const calculation = screen.getByText('Score calculation').closest('details')!;
      expect(calculation).not.toHaveAttribute('open');
      fireEvent.click(screen.getByText('Score calculation'));
      expect(calculation).toHaveAttribute('open');
    },
  );

  it('displays the source evidence persisted on a crypto finding', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);
    renderWithFinding({ ...FINDING, findingKind: 'CRYPTO', vulnerabilityId: 'CBOM-TEST',
      evidence: JSON.stringify({ sourceLocations: [{ location: 'src/LegacyCrypto.java', line: 23, offset: 4 }] }) });
    const table = await screen.findByRole('table', { name: 'CBOM source locations' });
    expect(within(table).getByText('src/LegacyCrypto.java')).toBeVisible();
    expect(within(table).getByText('23')).toBeVisible();
    expect(within(table).getByText('4')).toBeVisible();
  });

  it('says so when no Findings Score rule matched', () => {
    renderWithFinding({ ...FINDING, riskScore: 0, riskReasons: [] });
    expect(screen.getByText('No Findings Score rule matched this finding.')).toBeInTheDocument();
  });

  function workflowBodies(fetchSpy: { mock: { calls: unknown[][] } }) {
    return fetchSpy.mock.calls
      .filter((call) => String(call[0]).includes('/workflow') && (call[1] as RequestInit | undefined)?.method === 'PUT')
      .map((call) => JSON.parse(String((call[1] as RequestInit).body)) as Record<string, unknown>);
  }

  it('marks a false positive with the exception type and an unprefixed reason', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
    renderWithFinding(FINDING);
    fireEvent.click(screen.getByRole('button', { name: 'False Positive' }));
    fireEvent.change(screen.getByLabelText('Justification'), { target: { value: 'Scanner misread banner' } });
    fireEvent.click(screen.getByRole('button', { name: 'Mark False Positive' }));

    await waitFor(() => expect(workflowBodies(fetchSpy)).toHaveLength(1));
    const body = workflowBodies(fetchSpy)[0]!;
    expect(body).toMatchObject({ status: 'SUPPRESSED', exceptionType: 'FALSE_POSITIVE', suppressionReason: 'Scanner misread banner' });
    expect(body.suppressedUntil).toBeUndefined();
  });

  it('requires a justification before marking a false positive and never defaults one', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockRejectedValue(new Error('skip'));
    vi.spyOn(cveWorkbenchApi, 'getSavedAiSolution').mockRejectedValue(new Error('skip'));
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
    renderWithFinding(FINDING);
    fireEvent.click(screen.getByRole('button', { name: 'False Positive' }));
    const submit = within(screen.getByRole('dialog', { name: 'Mark as False Positive' })).getByRole('button', { name: 'Mark False Positive' });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Justification'), { target: { value: '   ' } });
    expect(submit).toBeDisabled();
    expect(workflowBodies(fetchSpy)).toHaveLength(0);
  });

  it('blocks Defer until an expiry is chosen, then sends a DEFERRED exception with it', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
    renderWithFinding(FINDING);
    fireEvent.click(screen.getByRole('button', { name: 'Defer' }));
    const dialog = screen.getByRole('dialog', { name: 'Defer Finding' });
    const submit = within(dialog).getByRole('button', { name: 'Defer' });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Expires'), { target: { value: '2099-06-30' } });
    expect(submit).toBeEnabled();
    fireEvent.click(submit);

    await waitFor(() => expect(workflowBodies(fetchSpy)).toHaveLength(1));
    expect(workflowBodies(fetchSpy)[0]).toMatchObject({
      status: 'SUPPRESSED', exceptionType: 'DEFERRED', suppressedUntil: '2099-06-30T00:00:00.000Z' });
  });

  it('labels a suppressed finding by its exception type and shows the deferral date only for deferrals', () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    const { unmount } = renderWithFinding({ ...FINDING, status: 'SUPPRESSED', exceptionType: 'FALSE_POSITIVE', suppressionReason: 'Scanner misread banner' });
    expect(screen.getAllByText('False Positive').length).toBeGreaterThan(0);
    expect(screen.queryByText('Deferred')).not.toBeInTheDocument();
    expect(screen.queryByText('Deferral Date')).not.toBeInTheDocument();
    unmount();

    renderWithFinding({ ...FINDING, status: 'SUPPRESSED', exceptionType: 'DEFERRED', suppressionReason: 'PENDING_PATCH', suppressedUntil: '2099-06-30T00:00:00Z' });
    expect(screen.getAllByText('Deferred').length).toBeGreaterThan(0);
    expect(screen.getByText('Deferral Date')).toBeInTheDocument();
  });

  it('labelComesFromExceptionType', () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    // The stored type wins over a contradicting reason prefix: this row is an accepted risk, not a false positive.
    renderWithFinding({
      ...FINDING, status: 'SUPPRESSED', exceptionType: 'ACCEPTED_RISK',
      suppressionReason: 'FALSE_POSITIVE: copied from an old ticket', suppressedUntil: '2099-06-30T00:00:00Z',
    });
    expect(screen.getAllByText('Accepted Risk').length).toBeGreaterThan(0);
    expect(screen.queryByText('False Positive')).not.toBeInTheDocument();
  });

  it('acceptRiskRequiresExpiryAndControl', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockRejectedValue(new Error('skip'));
    vi.spyOn(cveWorkbenchApi, 'getSavedAiSolution').mockRejectedValue(new Error('skip'));
    // A fresh Response per call: the exception panel also reads the summary through fetch.
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
    renderWithFinding(FINDING);
    fireEvent.click(screen.getByRole('button', { name: 'Accept Risk' }));
    const dialog = screen.getByRole('dialog', { name: 'Accept Risk' });
    const submit = within(dialog).getByRole('button', { name: 'Accept Risk' });
    expect(submit).toBeDisabled();

    fireEvent.change(screen.getByLabelText('Justification'), { target: { value: 'Host is air-gapped' } });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Expires'), { target: { value: '2099-06-30' } });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Compensating control'), { target: { value: 'No inbound network path' } });
    expect(submit).toBeEnabled();
    fireEvent.click(submit);

    await waitFor(() => expect(workflowBodies(fetchSpy)).toHaveLength(1));
    expect(workflowBodies(fetchSpy)[0]).toMatchObject({
      status: 'SUPPRESSED', exceptionType: 'ACCEPTED_RISK', suppressionReason: 'Host is air-gapped',
      suppressedUntil: '2099-06-30T00:00:00.000Z', compensatingControl: 'No inbound network path' });
    expect(await screen.findByText('Risk accepted.')).toBeInTheDocument();
  });

  it('nonCryptoRequestFlowShownWhenPolicyRequires', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockRejectedValue(new Error('skip'));
    vi.spyOn(cveWorkbenchApi, 'getSavedAiSolution').mockRejectedValue(new Error('skip'));
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => (init?.method === 'PUT'
      ? new Response(JSON.stringify({
        code: 'EXCEPTION_REQUEST_REQUIRED', error: 'Tenant policy requires an approved suppression request for CRITICAL findings',
      }), { status: 409, headers: { 'content-type': 'application/json' } })
      : new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } })));
    const request = vi.spyOn(api, 'requestFindingSuppression').mockResolvedValue({
      id: 'request-1', findingId: FINDING.id, findingKind: 'VULNERABILITY', severityAtRequest: 'CRITICAL',
      requestedBy: ANALYST.principal, requestedAt: '2026-11-02T00:00:00Z', decisionDueAt: '2026-11-16T00:00:00Z',
      reason: 'Scanner misread', compensatingControl: 'Vendor confirmed', proposedSuppressedUntil: null, status: 'REQUESTED',
    });
    renderWithFinding(FINDING);

    // The direct attempt is refused by policy: the page offers the request flow instead of a generic error.
    fireEvent.click(screen.getByRole('button', { name: 'False Positive' }));
    fireEvent.change(screen.getByLabelText('Justification'), { target: { value: 'Scanner misread' } });
    const markFalsePositive = screen.getByRole('button', { name: 'Mark False Positive' });
    expect(markFalsePositive).toBeEnabled();
    fireEvent.click(markFalsePositive);

    const dialog = await screen.findByRole('dialog', { name: 'Request exception' });
    expect(within(dialog).getByText(/Tenant policy requires an approved request/)).toBeInTheDocument();
    expect(screen.queryByText(/EXCEPTION_REQUEST_REQUIRED/)).not.toBeInTheDocument();
    // The justification carries over; a false positive asks for neither an expiry nor a compensating control.
    expect(within(dialog).getByLabelText('Reason')).toHaveValue('Scanner misread');
    expect(within(dialog).queryByLabelText('Expires')).not.toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Submit Request' }));

    await waitFor(() => expect(request).toHaveBeenCalledWith(FINDING.id, {
      reason: 'Scanner misread', compensatingControl: null, proposedSuppressedUntil: null, exceptionType: 'FALSE_POSITIVE',
    }));
    expect(await screen.findByText('Exception request submitted for tenant-admin review.')).toBeInTheDocument();
  });

  it('shows the exception panel with owners kept apart for a suppressed finding', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'getFindingExceptionSummary').mockResolvedValue({
      findingId: FINDING.id, findingKind: 'VULNERABILITY', findingStatus: 'SUPPRESSED', exceptionType: 'ACCEPTED_RISK',
      exceptionState: 'ACTIVE', reason: 'Air-gapped', compensatingControl: 'No inbound path', suppressedUntil: '2099-06-30T00:00:00Z',
      currentOwnerTeam: { id: 't-id', name: 'Identity' }, currentOwnershipStatus: 'OWNED',
      requestedBy: 'analyst@example.com', requestedAt: '2026-11-01T00:00:00Z', ownerTeamAtRequest: { id: 't-pay', name: 'Payments' },
      decidedBy: 'admin@example.com', decidedAt: '2026-11-02T00:00:00Z', ownerTeamAtDecision: { id: 't-id', name: 'Identity' },
    });
    renderWithFinding({ ...FINDING, status: 'SUPPRESSED', exceptionType: 'ACCEPTED_RISK', suppressionReason: 'Air-gapped', suppressedUntil: '2099-06-30T00:00:00Z' });

    const panel = await screen.findByLabelText('Exception');
    expect(await within(panel).findByText('No inbound path')).toBeInTheDocument();
    expect(within(panel).getByText('Owner at request').nextSibling).toHaveTextContent('Payments');
    expect(within(panel).getByText('Owner at decision').nextSibling).toHaveTextContent('Identity');
    expect(within(panel).getByText('Current owner').nextSibling).toHaveTextContent('Identity');
  });

  it('falls back to the old reason prefix for rows without an exception type', () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    renderWithFinding({ ...FINDING, status: 'SUPPRESSED', suppressionReason: 'FALSE_POSITIVE: legacy row' });
    expect(screen.getAllByText('False Positive').length).toBeGreaterThan(0);
  });

  it('opens workflow actions in a named dialog with labelled fields', () => {
    renderWithFinding(FINDING);
    fireEvent.click(screen.getByRole('button', { name: 'Defer' }));
    const dialog = screen.getByRole('dialog', { name: 'Defer Finding' });
    expect(dialog).toBeInTheDocument();
    expect(screen.getByLabelText('Reason')).toBeInTheDocument();
    expect(screen.getByLabelText('Expires')).toBeInTheDocument();
    fireEvent.keyDown(dialog, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('hides workflow action buttons when the finding is already RESOLVED', () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockResolvedValue(undefined as never);
    vi.spyOn(cveWorkbenchApi, 'getSavedAiSolution').mockResolvedValue(null as never);
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);

    renderWithFinding({ ...FINDING, status: 'RESOLVED' });

    // Resolved findings show neither "Create Incident" nor Defer/Resolve/FP/Under Investigation
    expect(screen.queryByRole('button', { name: /Create Incident/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Defer' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Under Investigation/ })).not.toBeInTheDocument();
    expect(screen.getAllByText('Resolved').length).toBeGreaterThan(0);
  });
  it('loads the finding directly when opened by URL without router state', async () => {
    const lookup = vi.spyOn(api, 'getFinding').mockResolvedValue(FINDING);
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockRejectedValue(new Error('skip'));
    vi.spyOn(cveWorkbenchApi, 'getSavedAiSolution').mockRejectedValue(new Error('skip'));
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);

    renderWithProviders(<FindingDetailPage findingRef={FINDING.id} />);

    expect(screen.getByRole('heading', { name: 'Loading finding' })).toBeInTheDocument();
    expect((await screen.findAllByText('F-001')).length).toBeGreaterThan(0);
    expect(lookup).toHaveBeenCalledWith(FINDING.id);
  });

  it('shows a crypto finding as its own panel and never looks its rule id up as a CVE', async () => {
    const cveDetail = vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockRejectedValue(new Error('skip'));
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);

    renderWithFinding({
      ...FINDING,
      findingKind: 'CRYPTO',
      vulnerabilityId: 'CBOM-WEAK-HASH',
      packageName: 'SHA-1',
      evidence: JSON.stringify({ detail: 'SHA-1 collisions are practical', recommendation: 'Move to SHA-256' }),
    });

    expect(await screen.findByText('Crypto finding')).toBeInTheDocument();
    expect(screen.getByText('SHA-1 collisions are practical')).toBeInTheDocument();
    expect(screen.getByText('Move to SHA-256')).toBeInTheDocument();
    expect(screen.queryByText('Vulnerability')).not.toBeInTheDocument();
    expect(cveDetail).not.toHaveBeenCalled();
  });

  it('routes crypto suppression through a time-bounded request with a compensating control', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);
    const requestSuppression = vi.spyOn(api, 'requestFindingSuppression').mockResolvedValue({
      id: 'request-1',
      findingId: FINDING.id,
      findingKind: 'CRYPTO',
      severityAtRequest: 'CRITICAL',
      requestedBy: ANALYST.principal,
      requestedAt: '2026-11-02T00:00:00Z',
      decisionDueAt: '2026-11-16T00:00:00Z',
      reason: 'COMPENSATING_CONTROL',
      compensatingControl: 'TLS termination rejects SHA-1 certificates',
      proposedSuppressedUntil: '2099-01-01T00:00:00.000Z',
      status: 'PENDING',
    });

    renderWithFinding({
      ...FINDING,
      findingKind: 'CRYPTO',
      vulnerabilityId: 'CBOM-WEAK-HASH',
    });

    expect(await screen.findByText('No suppression requests exist for this cryptographic finding.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'False Positive' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Request Suppression' }));
    expect(screen.getByRole('dialog', { name: 'Request Cryptographic Suppression' })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'COMPENSATING_CONTROL' } });
    fireEvent.change(screen.getByLabelText('Compensating control'), { target: { value: 'TLS termination rejects SHA-1 certificates' } });
    fireEvent.change(screen.getByLabelText('Expires'), { target: { value: '2099-01-01' } });
    fireEvent.click(screen.getByRole('button', { name: 'Submit Request' }));

    await waitFor(() => expect(requestSuppression).toHaveBeenCalledWith(FINDING.id, expect.objectContaining({
      reason: 'COMPENSATING_CONTROL',
      compensatingControl: 'TLS termination rejects SHA-1 certificates',
    })));
    expect(await screen.findByText('Suppression request submitted for tenant-admin review.')).toBeInTheDocument();
  });

  it('lets a tenant admin decide a pending crypto suppression request', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([{
      id: 'request-1', findingId: FINDING.id, findingKind: 'CRYPTO', severityAtRequest: 'HIGH',
      requestedBy: 'analyst@example.com', requestedAt: '2026-11-02T00:00:00Z',
      decisionDueAt: '2026-11-16T00:00:00Z', reason: 'PENDING_PATCH',
      compensatingControl: 'Restricted network access', proposedSuppressedUntil: '2026-12-01T00:00:00Z',
      status: 'PENDING',
    }]);
    const decide = vi.spyOn(api, 'decideFindingSuppression').mockResolvedValue({
      id: 'request-1', findingId: FINDING.id, findingKind: 'CRYPTO', severityAtRequest: 'HIGH',
      requestedBy: 'analyst@example.com', requestedAt: '2026-11-02T00:00:00Z',
      decisionDueAt: '2026-11-16T00:00:00Z', reason: 'PENDING_PATCH',
      compensatingControl: 'Restricted network access', proposedSuppressedUntil: '2026-12-01T00:00:00Z',
      status: 'REJECTED', decidedBy: TENANT_ADMIN.principal, decidedAt: '2026-11-03T00:00:00Z',
    });

    renderWithFinding({ ...FINDING, findingKind: 'CRYPTO', vulnerabilityId: 'CBOM-WEAK-HASH' }, TENANT_ADMIN);

    fireEvent.click(await screen.findByRole('button', { name: 'Reject' }));
    await waitFor(() => expect(decide).toHaveBeenCalledWith('request-1', { decision: 'REJECT' }));
  });

  it('lets a tenant admin directly suppress a noncritical crypto finding', async () => {
    const cryptoFinding = { ...FINDING, findingKind: 'CRYPTO', severity: 'HIGH', vulnerabilityId: 'CBOM-WEAK-HASH' };
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);
    const suppress = vi.spyOn(api, 'suppressFindingDirectly').mockResolvedValue(undefined);
    vi.spyOn(api, 'getFinding').mockResolvedValue({ ...cryptoFinding, status: 'SUPPRESSED' });

    renderWithFinding(cryptoFinding, TENANT_ADMIN);

    fireEvent.click(await screen.findByRole('button', { name: 'Suppress Directly' }));
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'PENDING_PATCH' } });
    fireEvent.change(screen.getByLabelText('Compensating control'), { target: { value: 'Isolated network segment' } });
    fireEvent.change(screen.getByLabelText('Expires'), { target: { value: '2099-01-01' } });
    fireEvent.click(screen.getByRole('button', { name: 'Suppress' }));

    await waitFor(() => expect(suppress).toHaveBeenCalledWith(FINDING.id, expect.objectContaining({ reason: 'PENDING_PATCH' })));
    expect(await screen.findByText('Finding suppressed under the tenant policy.')).toBeInTheDocument();
  });

  it('explains a missing finding without claiming the link works', async () => {
    vi.spyOn(api, 'getFinding').mockRejectedValue(new ApiError('Not found', 404));

    renderWithProviders(<FindingDetailPage findingRef="F-10420" />);

    expect(await screen.findByRole('heading', { name: 'Finding not found' })).toBeInTheDocument();
    expect(screen.getByText(/No finding matches F-10420/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Retry finding' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Back to Findings/ })).toBeInTheDocument();
  });

  it('shows a denied state for a finding outside the actor scope', async () => {
    vi.spyOn(api, 'getFinding').mockRejectedValue(new ApiError('Forbidden', 403));

    renderWithProviders(<FindingDetailPage findingRef={FINDING.id} />);

    expect(await screen.findByRole('heading', { name: 'Finding not accessible' })).toBeInTheDocument();
    expect(screen.getByText('You do not have access to this finding in the current workspace.')).toBeInTheDocument();
  });

  it('offers retry when the finding lookup fails for another reason', async () => {
    const lookup = vi.spyOn(api, 'getFinding').mockRejectedValue(new ApiError('Server error', 500));

    renderWithProviders(<FindingDetailPage findingRef={FINDING.id} />);

    expect(await screen.findByRole('heading', { name: 'Finding could not be loaded' }, { timeout: 5000 })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry finding' }));
    await waitFor(() => expect(lookup.mock.calls.length).toBeGreaterThan(1));
  });
  it('keeps the finding visible when the remediation options panel fails', async () => {
    vi.spyOn(cveWorkbenchApi, 'getCveDetail').mockRejectedValue(new Error('skip'));
    vi.spyOn(cveWorkbenchApi, 'getSavedAiSolution').mockRejectedValue(new Error('skip'));
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(fixIntelligenceApi, 'context').mockRejectedValue(new Error('down'));

    renderWithFinding(FINDING);

    expect(await screen.findByText('Fix Intelligence is unavailable right now.')).toBeInTheDocument();
    expect(screen.getAllByText('F-001').length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: 'Retry remediation options' })).toBeInTheDocument();
  });

  it('requests and accepts crypto verification through labelled dialogs instead of browser prompts', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingTicketAttempts').mockResolvedValue([]);
    const prompt = vi.spyOn(window, 'prompt');
    const crypto: Finding = { ...FINDING, findingKind: 'CRYPTO', vulnerabilityId: 'CBOM-WEAK-KEY' };
    const update = vi.spyOn(api, 'updateFindingVerification').mockRejectedValueOnce(new Error('Verification store unavailable'))
      .mockResolvedValue({} as never);
    vi.spyOn(api, 'getFinding').mockResolvedValue({ ...crypto, verificationStatus: 'REQUESTED', targetState: 'RSA-3072' });
    renderWithFinding(crypto);

    fireEvent.click(await screen.findByRole('button', { name: 'Request Verification' }));
    const dialog = screen.getByRole('dialog', { name: 'Request remediation verification' });
    expect(screen.getByRole('button', { name: 'Request verification' })).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Target cryptographic state'), { target: { value: 'RSA-3072' } });
    fireEvent.click(screen.getByRole('button', { name: 'Request verification' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Verification store unavailable');
    expect(screen.getByLabelText('Target cryptographic state')).toHaveValue('RSA-3072');
    expect(dialog).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Request verification' }));
    await waitFor(() => expect(update).toHaveBeenLastCalledWith(FINDING.id, { action: 'REQUEST', targetState: 'RSA-3072' }));
    expect(await screen.findByText('Verification requested. The finding remains open until evidence is accepted.')).toBeInTheDocument();

    fireEvent.click(await screen.findByRole('button', { name: 'Accept Verification' }));
    expect(screen.getByText('Target state: RSA-3072')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Verification evidence'), { target: { value: 'Assessment shows RSA-3072' } });
    expect(screen.getByRole('button', { name: 'Accept and resolve' })).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Assessment run ID that proves the target state'), { target: { value: 'run-9' } });
    fireEvent.click(screen.getByRole('button', { name: 'Accept and resolve' }));
    await waitFor(() => expect(update).toHaveBeenLastCalledWith(FINDING.id,
      { action: 'ACCEPT', evidence: 'Assessment shows RSA-3072', assessmentRunId: 'run-9' }));
    expect(prompt).not.toHaveBeenCalled();
  });

  it('shows a failed crypto ticket push and retries it', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingTicketAttempts').mockResolvedValue([{
      id: 'attempt-1', provider: 'jira', template: 'CRYPTO', outcome: 'FAILED', ticketKey: null,
      errorMessage: 'Jira rejected the request', attemptedBy: 'user-1', attemptedAt: '2026-11-02T00:00:00Z',
    }]);
    const create = vi.spyOn(api, 'createFindingTicket').mockResolvedValue({} as never);
    vi.spyOn(api, 'previewTickets').mockResolvedValue({
      batches: [{ bucket: 'UNOWNED', teamId: null, teamName: null, assignmentGroup: 'Service Desk', routingSource: 'TENANT_DEFAULT', findingIds: [FINDING.id] }],
      unroutable: [], excluded: [], tenantDefaultGroup: 'Service Desk', routingHash: 'h-1', expiresAt: null,
    });
    const finding = { ...FINDING, findingKind: 'CRYPTO' as const, vulnerabilityId: 'CBOM-WEAK-KEY' };
    vi.spyOn(api, 'getFinding').mockResolvedValue({ ...finding, incidentId: 'JIRA-123' });
    renderWithFinding(finding);

    expect(await screen.findByText('Jira rejected the request')).toBeInTheDocument();
    expect(screen.getByText(/crypto template/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry ticket' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create ticket' });
    expect(await within(dialog).findByText('Service Desk')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create ticket' }));
    await waitFor(() => expect(create).toHaveBeenCalledWith(FINDING.id, { routingHash: 'h-1' }));
    await waitFor(() => expect(screen.queryByRole('button', { name: /retry/i })).not.toBeInTheDocument());
  });

  it('opens an application finding’s affected asset through application inventory without loading host details', async () => {
    vi.spyOn(api,'listAssets').mockResolvedValue([{id:'kanra-app',name:'kanra',identifier:'urn:kanra',type:'APPLICATION',businessCriticality:'HIGH',state:'ACTIVE'}]);
    const host=vi.spyOn(api,'getHostAssetDetail');
    vi.spyOn(cveWorkbenchApi,'getCveDetail').mockRejectedValue(new Error('No CVE context required'));
    vi.spyOn(cveWorkbenchApi,'getSavedAiSolution').mockResolvedValue(null as never);
    renderWithFinding({...FINDING,assetType:'APPLICATION',assetName:'kanra',assetIdentifier:'urn:kanra'});
    fireEvent.click(await screen.findByRole('button',{name:/Affected Assets/}));
    expect(await screen.findByRole('link',{name:'kanra'})).toHaveAttribute('href','/inventory/applications/kanra-app?returnTo=%2Ffindings%2FF-001');
    expect(host).not.toHaveBeenCalled();
  });

  it('opens the CBOM component page from a crypto finding\'s affected asset instead of a host page', async () => {
    vi.spyOn(api, 'listAssets').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);
    vi.spyOn(api, 'listFindingTicketAttempts').mockResolvedValue([]);
    renderWithFinding({
      ...FINDING, findingKind: 'CRYPTO', vulnerabilityId: 'CBOM-MISSING-USAGE', packageName: 'Active credential encryption key slot',
      assetType: 'APPLICATION', evidence: JSON.stringify({ cbomFindingId: 'cf-9', cbomComponentId: 'cbom-comp-1' }),
    });

    fireEvent.click(await screen.findByRole('button', { name: /Affected Assets/ }));
    const link = screen.getByRole('link', { name: 'Active credential encryption key slot' });
    expect(link).toHaveAttribute('href', '/inventory/bom-components/cbom/cbom-comp-1?returnTo=%2Ffindings%2FF-001');
  });

  describe('create ticket entry point', () => {
    const preview = (hash: string, group: string, team: string) => ({
      unroutable: [], excluded: [], tenantDefaultGroup: null, routingHash: hash, expiresAt: null,
      batches: [{ bucket: 'TEAM' as const, teamId: 't', teamName: team, assignmentGroup: group, routingSource: 'TEAM_MAPPING' as const, findingIds: [FINDING.id] }],
    });
    function mockBase() {
      vi.spyOn(api, 'listAssets').mockResolvedValue([]);
      vi.spyOn(api, 'listFindingSuppressionRequests').mockResolvedValue([]);
      vi.spyOn(api, 'listFindingTicketAttempts').mockResolvedValue([]);
    }

    it('is hidden for a finding with a ticket, a closed finding and a read-only actor', async () => {
      mockBase();
      const { unmount } = renderWithFinding({ ...FINDING, incidentId: 'INC-1' });
      await screen.findAllByText('F-001');
      expect(screen.queryByRole('button', { name: 'Create ticket' })).not.toBeInTheDocument();
      unmount();
      const closed = renderWithFinding({ ...FINDING, status: 'RESOLVED' });
      await screen.findAllByText('F-001');
      expect(screen.queryByRole('button', { name: 'Create ticket' })).not.toBeInTheDocument();
      closed.unmount();
      renderWithFinding(FINDING, { ...ANALYST, roles: ['ROLE_READ_ONLY_AUDITOR'] });
      await screen.findAllByText('F-001');
      expect(screen.queryByRole('button', { name: 'Create ticket' })).not.toBeInTheDocument();
    });

    it('hides "+ Create Incident" for a resolved finding and for one that already has a ticket', async () => {
      mockBase();
      const { unmount } = renderWithFinding({ ...FINDING, status: 'RESOLVED' });
      await screen.findAllByText('F-001');
      expect(screen.queryByRole('button', { name: /\+ Create Incident/ })).not.toBeInTheDocument();
      unmount();
      renderWithFinding({ ...FINDING, incidentId: 'INC-1' });
      await screen.findAllByText('F-001');
      expect(screen.queryByRole('button', { name: /\+ Create Incident/ })).not.toBeInTheDocument();
    });

    it('findingDetailCreateIncidentOpensRoutingDialog', async () => {
      mockBase();
      const preview = vi.spyOn(api, 'previewTickets').mockResolvedValue({
        batches: [], unroutable: [], excluded: [], tenantDefaultGroup: null, routingHash: null, expiresAt: null,
      });
      const legacy = vi.spyOn(cveWorkbenchApi, 'createServiceNowIncident');
      renderWithFinding(FINDING);
      fireEvent.click(await screen.findByRole('button', { name: /\+ Create Incident/ }));
      const dialog = await screen.findByRole('dialog', { name: 'Create ticket' });
      await waitFor(() => expect(preview).toHaveBeenCalledWith({ findingIds: [FINDING.id] }));
      expect(within(dialog).getByRole('button', { name: 'Create ticket' })).toBeDisabled();
      expect(screen.queryByText('Create ServiceNow Incident')).not.toBeInTheDocument();
      expect(legacy).not.toHaveBeenCalled();
    });

    it('creates a ticket with the canonical preview and refreshes on a routing change', async () => {
      mockBase();
      vi.spyOn(api, 'previewTickets').mockResolvedValue(preview('h1', 'SN-PAY', 'Payments'));
      const create = vi.spyOn(api, 'createFindingTicket')
        .mockRejectedValueOnce(new ApiError('changed', 409, { code: 'TICKET_ROUTING_CHANGED', preview: preview('h2', 'SN-ID', 'Identity') }))
        .mockResolvedValue({} as never);
      vi.spyOn(api, 'getFinding').mockResolvedValue({ ...FINDING, incidentId: 'INC-9' });
      renderWithFinding(FINDING);
      expect(screen.queryByRole('button', { name: 'Create ticket' })).not.toBeInTheDocument();
      fireEvent.click(await screen.findByRole('button', { name: /\+ Create Incident/ }));
      const dialog = await screen.findByRole('dialog', { name: 'Create ticket' });
      expect(await within(dialog).findByText('SN-PAY')).toBeInTheDocument();
      fireEvent.click(within(dialog).getByRole('button', { name: 'Create ticket' }));
      expect(await within(dialog).findByText('SN-ID')).toBeInTheDocument();
      expect(create).toHaveBeenCalledWith(FINDING.id, { routingHash: 'h1' });
      fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm updated routing' }));
      await waitFor(() => expect(create).toHaveBeenLastCalledWith(FINDING.id, { routingHash: 'h2' }));
      await waitFor(() => expect(screen.queryByRole('button', { name: 'Create ticket' })).not.toBeInTheDocument());
    });
  });

  it('detailShowsPrincipalPickerWhenCanonical', async () => {
    vi.spyOn(api, 'listOwnershipPrincipals').mockResolvedValue([{ id: 'p-1', displayName: 'Ada Active' }]);
    vi.spyOn(api, 'getOwnershipPrincipal').mockResolvedValue({ id: 'p-0', displayName: 'Cy Current' });
    const update = vi.spyOn(apiClient, 'apiRequest').mockImplementation(async (path: string) => {
      if (String(path).endsWith('/workflow')) return {} as never;
      throw new ApiError('not found', 404);
    });
    const canonical: Finding = {
      ...FINDING,
      assigneePrincipalId: 'p-0',
      ownership: { displayName: 'Payments', ownershipStatus: 'OWNED', ownerTeam: 'Payments',
        supportGroup: 'CMDB Support' },
    };
    renderWithFinding(canonical, TENANT_ADMIN);

    expect(await screen.findByLabelText('Assignee')).toBeInTheDocument();
    // No free-text assignee box and no editable Assignment Group while the finding's domain is canonical.
    expect(screen.queryByText('Assignment Group')).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText('username or email')).not.toBeInTheDocument();
    // Raw CMDB values sit inside the collapsed evidence section, not beside the resolved owner.
    const evidence = screen.getByText('Observed ownership evidence').closest('details') as HTMLElement;
    expect(evidence).not.toHaveAttribute('open');
    expect(within(evidence).getByText('CMDB Support')).toBeInTheDocument();
    // The resolved owner team is visible outside the evidence section.
    const teamRow = screen.getByText('Owner Team').closest('.fd3-kv-row') as HTMLElement;
    expect(evidence.contains(teamRow)).toBe(false);
    expect(within(teamRow).getByText('Payments')).toBeInTheDocument();
    expect(within(evidence).queryByText('Owner Team')).not.toBeInTheDocument();

    await screen.findByRole('option', { name: 'Ada Active' });
    fireEvent.change(screen.getByLabelText('Assignee'), { target: { value: 'p-1' } });
    await waitFor(() => expect(update).toHaveBeenCalledWith(`/findings/${FINDING.id}/workflow`, expect.objectContaining({
      method: 'PUT', body: expect.stringContaining('"assigneePrincipalId":"p-1"') })));
  });

  it('shows only what the ownership envelope carries: who assigned the owner, and the support group as evidence', async () => {
    vi.spyOn(api, 'listOwnershipPrincipals').mockResolvedValue([]);
    renderWithFinding({
      ...FINDING,
      ownership: { displayName: 'Payments', ownershipStatus: 'OWNED', ownerTeam: 'Payments', sourceSystem: 'SERVICENOW',
        supportGroup: 'CMDB Support', supportGroupRole: 'EVIDENCE' },
    }, TENANT_ADMIN);

    const panel = (await screen.findByText('Owner Team')).closest('.fd3-kv-table') as HTMLElement;
    expect(within(panel).getByText('SERVICENOW')).toBeInTheDocument();
    const evidence = screen.getByText('Observed ownership evidence').closest('details') as HTMLElement;
    expect(within(evidence).getByText(/observed in the CMDB/)).toBeInTheDocument();
    // Fields the server never sends are not shown as empty rows.
    for (const label of ['Owner Email', 'Managed By', 'Department', 'Asset Assigned To', 'Last Ownership Sync']) {
      expect(screen.queryByText(label)).not.toBeInTheDocument();
    }
  });

  it('hides the evidence section when there is no observed support group', async () => {
    vi.spyOn(api, 'listOwnershipPrincipals').mockResolvedValue([]);
    renderWithFinding({ ...FINDING, ownership: { displayName: 'Unowned', ownershipStatus: 'UNOWNED' } }, TENANT_ADMIN);
    expect(await screen.findByText('Owner Team')).toBeInTheDocument();
    expect(screen.queryByText('Observed ownership evidence')).not.toBeInTheDocument();
  });

});
