import { screen, fireEvent, waitFor, within } from '@testing-library/react';
import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, api } from '../api/client';
import { ActorContextState } from '../features/auth/context';
import type { ActorContext } from '../features/auth/types';
import type { AiSecurityArtifact, AiSecurityFinding, AiSecurityPolicy } from '../features/ai-security/types';
import { renderWithProviders } from '../test/test-utils';
import { AiFindingDetailPage } from './AiFindingDetailPage';

const navigateMock = vi.fn();

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom');
  return {
    ...actual,
    useNavigate: () => navigateMock,
  };
});

const TENANT_ADMIN_ACTOR: ActorContext = {
  creator: false,
  principal: 'admin@example.com',
  userId: 'user-admin',
  tenantId: 'tenant-1',
  tenantName: 'Acme Security',
  roles: ['ROLE_TENANT_ADMIN'],
};

function renderAsTenantAdmin(ui: React.ReactElement, route?: string) {
  return renderWithProviders(
    <ActorContextState.Provider value={TENANT_ADMIN_ACTOR}>{ui}</ActorContextState.Provider>,
    route ? { route } : undefined,
  );
}

function buildFinding(overrides: Partial<AiSecurityFinding> = {}): AiSecurityFinding {
  return {
    id: 'finding-1',
    displayId: 'AIF-101B8AF0',
    policyId: 'AZURE_RAI_POLICY_NON_BLOCKING_FILTER',
    policyVersion: '1.0.0',
    artifactId: 'artifact-1',
    artifactName: 'Guardrails73',
    severity: 'HIGH',
    status: 'OPEN',
    title: 'Azure RAI policy contains a non-blocking filter',
    evidence: { facts: { state: 'KNOWN', value: true } },
    reviewDisposition: 'UNREVIEWED',
    firstObservedAt: '2026-08-04T15:22:15Z',
    lastObservedAt: '2026-08-05T15:22:15Z',
    resolvedAt: null,
    ...overrides,
  };
}

function buildPolicy(overrides: Partial<AiSecurityPolicy> = {}): AiSecurityPolicy {
  return {
    id: 'AZURE_RAI_POLICY_NON_BLOCKING_FILTER',
    version: '1.0.0',
    name: 'Azure RAI policy contains a non-blocking filter',
    severity: 'HIGH',
    lifecycle: 'PUBLISHED',
    artifactTypes: ['OTHER_AI_ARTIFACT'],
    requiredResourceFamilies: ['AZURE_RAI_POLICIES'],
    description: 'A guardrail RAI policy filter is configured to annotate rather than block.',
    remediation: 'Set the filter mode to Block for the affected content categories.',
    controlMappings: {},
    available: true,
    enabled: true,
    openFindings: 1,
    lifetimeFindings: 1,
    lastEvaluatedAt: '2026-08-05T00:00:00Z',
    decisionCoverage: 1,
    decisionCoverageThreshold: 0.95,
    decisionCoverageStatus: 'PASS',
    evaluatedArtifacts: 1,
    noDecisionCount: 0,
    ...overrides,
  };
}

function buildArtifact(overrides: Partial<AiSecurityArtifact> = {}): AiSecurityArtifact {
  return {
    id: 'artifact-1',
    provider: 'AZURE',
    providerResourceId: '/subscriptions/abc/resourceGroups/rg/providers/microsoft.cognitiveservices/accounts/guardrails73',
    artifactType: 'OTHER_AI_ARTIFACT',
    nativeKind: 'AZURE_RAI_POLICY',
    name: 'Guardrails73',
    accountId: 'abc-123',
    region: 'eastus2',
    active: true,
    attributes: { kind: 'Guardrail' },
    firstObservedAt: '2026-08-04T00:00:00Z',
    lastObservedAt: '2026-08-05T00:00:00Z',
    businessCriticality: null,
    environment: null,
    piiScanStatus: 'NOT_APPLICABLE',
    piiSource: null,
    piiInfoTypes: [],
    piiFindingCount: 0,
    piiLastScannedAt: null,
    attachmentState: 'STANDALONE_OPTIONAL',
    systemIds: [],
    ...overrides,
  };
}

describe('AiFindingDetailPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    navigateMock.mockReset();
  });

  it('renders finding identity and policy details on the Overview tab by default, with no evidence viewer', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);

    renderWithProviders(<AiFindingDetailPage findingId="finding-1" />);

    expect(await screen.findByText('AIF-101B8AF0')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Overview' })).toHaveClass('fd3-tab--active');
    expect(screen.getAllByText('Azure RAI policy contains a non-blocking filter')).toHaveLength(2);
    expect(screen.getByText('Set the filter mode to Block for the affected content categories.')).toBeInTheDocument();
    expect(screen.queryByText(/"state": "KNOWN"/)).not.toBeInTheDocument();
    expect(screen.queryByText('Evidence')).not.toBeInTheDocument();
  });

  it('shows Risk, the rules that set it and the deadline', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding({
      riskScore: 6.5,
      dueAt: '2026-12-26T00:00:00Z',
      riskReasons: [
        { option: 'FINDING.ruleSeverity', operator: 'is', value: 'HIGH', actual: 'HIGH', points: 3, floor: null },
        { option: 'ASSET.internetFacing', operator: '=', value: 'true', actual: true, points: 2, floor: null },
        { option: 'AI_CONTEXT.sensitiveData', operator: '=', value: 'true', actual: true, points: 1.5, floor: null },
      ],
    }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);

    renderWithProviders(<AiFindingDetailPage findingId="finding-1" />);

    expect(await screen.findByText('6.5')).toBeInTheDocument();
    const reasons = screen.getByLabelText('Risk reasons');
    expect(within(reasons).getByText('AI rule severity HIGH')).toBeInTheDocument();
    expect(within(reasons).getByText('Internet-facing')).toBeInTheDocument();
    expect(within(reasons).getByText('Sensitive data')).toBeInTheDocument();
    expect(screen.getByText('Due date')).toBeInTheDocument();
  });

  it('shows artifact details in the Artifact tab', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());

    renderWithProviders(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    fireEvent.click(screen.getByRole('button', { name: 'Artifact' }));
    expect(await screen.findByText('eastus2')).toBeInTheDocument();
    expect(screen.getByText('AZURE')).toBeInTheDocument();
  });

  it('submits a review disposition when an action button is clicked', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    const review = vi.spyOn(api, 'reviewAiSecurityFinding').mockResolvedValue(buildFinding({ reviewDisposition: 'CONFIRMED' }));

    renderWithProviders(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    await waitFor(() => expect(review).toHaveBeenCalledWith('finding-1', 'CONFIRMED'));
  });

  it('marks a false positive through the common workflow with an exception type', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    const workflow = vi.spyOn(api, 'updateFindingWorkflow').mockResolvedValue({} as never);

    renderAsTenantAdmin(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    fireEvent.click(screen.getByRole('button', { name: 'Mark false positive (exception)' }));
    const dialog = await screen.findByRole('dialog', { name: 'Mark as False Positive' });
    expect(within(dialog).getByRole('button', { name: 'Mark False Positive' })).toBeDisabled();
    fireEvent.change(within(dialog).getByLabelText('Justification'), { target: { value: 'Scanner misread' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Mark False Positive' }));
    await waitFor(() => expect(workflow).toHaveBeenCalledWith('finding-1', expect.objectContaining({
      status: 'SUPPRESSED', exceptionType: 'FALSE_POSITIVE', suppressionReason: 'Scanner misread', actor: 'admin@example.com',
    })));
  });

  it('labels the evidence-only review and the canonical exception so they cannot be confused', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    const review = vi.spyOn(api, 'reviewAiSecurityFinding').mockResolvedValue(buildFinding({ reviewDisposition: 'FALSE_POSITIVE' }));
    const workflow = vi.spyOn(api, 'updateFindingWorkflow').mockResolvedValue({} as never);

    renderAsTenantAdmin(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    expect(screen.getByRole('button', { name: 'Review: false positive' })).toHaveAttribute('title', expect.stringMatching(/does not suppress/));
    expect(screen.getByRole('button', { name: 'Mark false positive (exception)' })).toHaveAttribute('title', expect.stringMatching(/exception/));
    fireEvent.click(screen.getByRole('button', { name: 'Review: false positive' }));
    await waitFor(() => expect(review).toHaveBeenCalledWith('finding-1', 'FALSE_POSITIVE'));
    expect(workflow).not.toHaveBeenCalled();
  });

  it('offers the request flow when tenant policy refuses a direct false positive', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'updateFindingWorkflow').mockRejectedValue(new ApiError(
      '[EXCEPTION_REQUEST_REQUIRED] Tenant policy requires an approved suppression request', 409,
      { code: 'EXCEPTION_REQUEST_REQUIRED', error: 'Tenant policy requires an approved suppression request' }));

    renderAsTenantAdmin(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');
    fireEvent.click(screen.getByRole('button', { name: 'Mark false positive (exception)' }));
    fireEvent.change(within(await screen.findByRole('dialog', { name: 'Mark as False Positive' })).getByLabelText('Justification'),
      { target: { value: 'Scanner misread' } });
    fireEvent.click(screen.getByRole('button', { name: 'Mark False Positive' }));

    expect(await screen.findByText(/Tenant policy requires an approved request/)).toBeInTheDocument();
    expect(screen.queryByText(/False positive could not be saved/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Request exception' }));
    expect(await screen.findByRole('dialog', { name: 'Request exception' })).toBeInTheDocument();
  });

  it('labels a suppressed AI false positive by its type even for a viewer who cannot load the summary', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding({
      status: 'SUPPRESSED', exceptionType: 'FALSE_POSITIVE', suppressionReason: 'Scanner misread', suppressedUntil: null }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    const summary = vi.spyOn(api, 'getFindingExceptionSummary');

    renderWithProviders(<AiFindingDetailPage findingId="finding-1" />);

    const panel = await screen.findByLabelText('Exception');
    expect(within(panel).getByText('Type').nextSibling).toHaveTextContent('False Positive');
    expect(within(panel).queryByText('Deferred')).not.toBeInTheDocument();
    expect(within(panel).queryByText('Expires')).not.toBeInTheDocument();
    expect(within(panel).getByText('Reopening').nextSibling).toHaveTextContent(/No expiry/);
    expect(summary).not.toHaveBeenCalled();
  });

  it('shows the shared exception panel for a suppressed AI finding', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding({ status: 'SUPPRESSED' }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'getFindingExceptionSummary').mockResolvedValue({
      findingId: 'finding-1', findingKind: 'AI_POSTURE', findingStatus: 'SUPPRESSED', exceptionType: 'FALSE_POSITIVE',
      exceptionState: 'ACTIVE', reason: 'Scanner misread', decidedBy: 'admin@example.com', decidedAt: '2026-11-02T00:00:00Z',
      currentOwnerTeam: { id: 't1', name: 'AI Platform' }, currentOwnershipStatus: 'OWNED', ownerTeamAtDecision: { id: 't1', name: 'AI Platform' },
    });

    renderAsTenantAdmin(<AiFindingDetailPage findingId="finding-1" />);

    const panel = await screen.findByLabelText('Exception');
    expect(await within(panel).findByText(/^admin@example\.com, /)).toBeInTheDocument();
    expect(within(panel).getByText('Current owner').nextSibling).toHaveTextContent('AI Platform');
    expect(within(panel).getByText('Target')).toBeInTheDocument();
  });

  it('navigates back to the AI findings list', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);

    renderWithProviders(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    fireEvent.click(screen.getByRole('button', { name: '← Back' }));
    expect(navigateMock).toHaveBeenCalledWith('/findings/ai');
  });

  it('shows a not-found state for an unknown finding', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockRejectedValue(new Error('not found'));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);

    renderWithProviders(<AiFindingDetailPage findingId="does-not-exist" />);

    expect(await screen.findByText(/could not be found/)).toBeInTheDocument();
  });

  it('does not show Create Incident or Resolve for a user with no workflow roles', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);

    renderWithProviders(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    expect(screen.queryByRole('button', { name: '+ Create Incident' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Resolve' })).not.toBeInTheDocument();
  });

  it('resolves an open finding via the workflow endpoint for a tenant admin', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding({ status: 'OPEN' }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    const workflow = vi.spyOn(api, 'updateFindingWorkflow').mockResolvedValue({});

    renderAsTenantAdmin(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    fireEvent.click(screen.getByRole('button', { name: 'Resolve' }));
    await waitFor(() => expect(workflow).toHaveBeenCalledWith(
      'finding-1',
      expect.objectContaining({ status: 'RESOLVED' }),
    ));
  });

  it('shows Re-open instead of Resolve once a finding is no longer open', async () => {
    vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding({ status: 'RESOLVED' }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);

    renderAsTenantAdmin(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    expect(screen.queryByRole('button', { name: 'Resolve' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Re-open' })).toBeInTheDocument();
  });

  it('previews the owner routing and creates the ticket with the preview hash', async () => {
    const getFinding = vi.spyOn(api, 'getAiSecurityFinding').mockResolvedValue(buildFinding());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'previewTickets').mockResolvedValue({
      batches: [{ bucket: 'UNOWNED', teamId: null, teamName: null, assignmentGroup: 'Service Desk', routingSource: 'TENANT_DEFAULT', findingIds: ['finding-1'] }],
      unroutable: [], excluded: [], tenantDefaultGroup: 'Service Desk', routingHash: 'h-1', expiresAt: null,
    });
    const createTicket = vi.spyOn(api, 'createFindingTicket').mockResolvedValue({
      provider: 'jira', providerName: 'Jira', ticketKey: 'SEC-1', ticketId: '1', url: null, status: 'To Do', message: 'created',
    } as never);

    renderAsTenantAdmin(<AiFindingDetailPage findingId="finding-1" />);
    await screen.findByText('AIF-101B8AF0');

    fireEvent.click(screen.getByRole('button', { name: '+ Create Incident' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create ticket' });
    expect(await within(dialog).findByText('Service Desk')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Create ticket' }));
    await waitFor(() => expect(createTicket).toHaveBeenCalledWith('finding-1', { routingHash: 'h-1' }));
    await waitFor(() => expect(getFinding.mock.calls.length).toBeGreaterThan(1));
  });

});
