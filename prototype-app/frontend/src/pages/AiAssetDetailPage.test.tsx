import { screen, fireEvent, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useLocation } from 'react-router-dom';
import { api, ApiError } from '../api/client';
import { mockElementDimensionsForReactFlow } from '../features/ai-security/test-support';
import type { AiSecurityArtifact, AiSecurityFinding, AiSecurityPolicy } from '../features/ai-security/types';
import { renderWithProviders } from '../test/test-utils';
import { ActorContextState } from '../features/auth/context';
import { AiAssetDetailPage } from './AiAssetDetailPage';

function buildArtifact(overrides: Partial<AiSecurityArtifact> = {}): AiSecurityArtifact {
  return {
    id: 'artifact-1',
    provider: 'AZURE',
    providerResourceId: '/subscriptions/abc/resourceGroups/rg/providers/microsoft.botservice/botservices/claims-triage-agent',
    artifactType: 'AI_AGENT',
    nativeKind: 'AZURE_BOT_SERVICES',
    name: 'claims-triage-agent45800',
    accountId: 'abc-123',
    region: 'GLOBAL',
    active: true,
    attributes: { kind: 'azurebot', msaAppType: 'SingleTenant' },
    firstObservedAt: '2026-06-01T00:00:00Z',
    lastObservedAt: '2026-07-30T23:00:00Z',
    businessCriticality: null,
    environment: null,
    piiScanStatus: 'NOT_APPLICABLE',
    piiSource: null,
    piiInfoTypes: [],
    piiFindingCount: 0,
    piiLastScannedAt: null,
    attachmentState: 'ROOT',
    systemIds: [],
    ...overrides,
  };
}

function buildPolicy(overrides: Partial<AiSecurityPolicy> = {}): AiSecurityPolicy {
  return {
    id: 'AZURE_BOT_PUBLIC_ENDPOINT',
    version: '1.0.0',
    name: 'Public bot endpoint exposed',
    severity: 'HIGH',
    lifecycle: 'PUBLISHED',
    artifactTypes: ['AI_AGENT'],
    requiredResourceFamilies: ['AZURE_BOT_SERVICES'],
    description: 'A bot service exposes a public messaging endpoint without network restrictions.',
    remediation: 'Restrict the endpoint to private networking or add authentication.',
    enabled: true,
    openFindings: 1,
    lifetimeFindings: 1,
    lastEvaluatedAt: '2026-07-01T00:00:00Z',
    decisionCoverage: 1,
    decisionCoverageThreshold: 0.95,
    decisionCoverageStatus: 'PASS',
    evaluatedArtifacts: 1,
    noDecisionCount: 0,
    ...overrides,
  };
}

function buildFinding(overrides: Partial<AiSecurityFinding> = {}): AiSecurityFinding {
  return {
    id: 'finding-1',
    displayId: 'AIF-001',
    policyId: 'AZURE_BOT_PUBLIC_ENDPOINT',
    policyVersion: '1.0.0',
    artifactId: 'artifact-1',
    artifactName: 'claims-triage-agent45800',
    severity: 'HIGH',
    status: 'OPEN',
    title: 'Public bot endpoint exposed',
    evidence: {},
    reviewDisposition: 'NEEDS_INVESTIGATION',
    firstObservedAt: '2026-06-01T00:00:00Z',
    lastObservedAt: '2026-07-01T00:00:00Z',
    resolvedAt: null,
    ...overrides,
  };
}

function LocationDisplay() {
  const location = useLocation();
  return <output data-testid="location">{location.pathname}{location.search}</output>;
}

describe('AiAssetDetailPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('keeps versions in details and can label the same version as definition and served', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact({ nativeKind: 'AZURE_FOUNDRY_AGENTS' }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: true });
    vi.spyOn(api, 'listAiAgentVersions').mockResolvedValue({ items: [{ id: 'version-1', name: 'Support v1', nativeKind: 'AZURE_FOUNDRY_AGENT_VERSIONS', definitionVersion: true, servedVersion: true, lastObservedAt: '2026-10-05T00:00:00Z' }], page: 0, size: 50, total: 1 });
    renderWithProviders(<><AiAssetDetailPage artifactId="artifact-1" /><LocationDisplay /></>);
    expect(await screen.findByRole('button', { name: 'Support v1' })).toBeInTheDocument();
    expect(screen.getByText('Definition / latest')).toBeInTheDocument();
    expect(screen.getByText('Served')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Support v1' }));
    expect(screen.getByTestId('location')).toHaveTextContent('/inventory/ai/version-1');
  });

  it('renders the asset identity and opens on the Overview tab by default', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [buildFinding()], page: 0, size: 200, total: 1 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);

    expect(await screen.findByText('claims-triage-agent45800')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Overview' })).toHaveClass('fd3-tab--active');
    expect(screen.getByText('Resource details')).toBeInTheDocument();
    expect(screen.getByText('Observed facts')).toBeInTheDocument();
    expect(screen.queryByText('Public bot endpoint exposed')).not.toBeInTheDocument();
  });

  it('renders array-of-object observed attributes (e.g. guardrail content filters) as readable summaries, not "N items"', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact({
      artifactType: 'OTHER_AI_ARTIFACT',
      nativeKind: 'AWS_BEDROCK_GUARDRAIL',
      attributes: {
        status: 'READY',
        minimumStrength: 'HIGH',
        contentFilterCount: 1,
        contentFilters: [
          { type: 'HATE', inputStrength: 'HIGH', outputStrength: 'HIGH' },
        ],
        deniedTopics: [],
      },
    }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);

    expect(await screen.findByText('Observed facts')).toBeInTheDocument();
    // A one-item array of an object renders its fields inline instead of collapsing to "1 item".
    expect(screen.getByText(/type: HATE/)).toBeInTheDocument();
    expect(screen.getByText(/inputStrength: HIGH/)).toBeInTheDocument();
    expect(screen.queryByText('1 item')).not.toBeInTheDocument();
    // An empty array still renders as "None", not an empty/garbled string.
    expect(screen.getAllByText('None').length).toBeGreaterThan(0);
  });

  it('shows an explicit insufficient-evidence state for unknown data sensitivity', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact({
      artifactType: 'DATA_STORE',
      nativeKind: 'AZURE_STORAGE_ACCOUNT',
      piiScanStatus: 'UNKNOWN',
    }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);

    expect(await screen.findByText('Unknown — insufficient evidence')).toBeInTheDocument();
  });

  it('shows applicable policies scoped to this artifact type in the Policies tab', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([
      buildPolicy(),
      buildPolicy({ id: 'OTHER_MODEL_POLICY', name: 'Model-only policy', artifactTypes: ['AI_MODEL'] }),
    ]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [buildFinding()], page: 0, size: 200, total: 1 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);
    await screen.findByText('claims-triage-agent45800');

    fireEvent.click(screen.getByRole('button', { name: /^Policies/ }));
    expect(await screen.findByText('Public bot endpoint exposed')).toBeInTheDocument();
    expect(screen.queryByText('Model-only policy')).not.toBeInTheDocument();
  });

  it('asks an admin to confirm before turning a covering policy off', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });
    const update = vi.spyOn(api, 'setAiGridPolicyEnabled').mockResolvedValue({ policyId: 'AZURE_BOT_PUBLIC_ENDPOINT', enabled: false, affectedFindings: 0 });
    renderWithProviders(
      <ActorContextState.Provider value={{ creator: false, principal: 'a', userId: 'u', tenantId: 't', tenantName: 'T', roles: ['ROLE_TENANT_ADMIN'] }}>
        <AiAssetDetailPage artifactId="artifact-1" />
      </ActorContextState.Provider>,
    );
    await screen.findByText('claims-triage-agent45800');
    fireEvent.click(screen.getByRole('button', { name: /^Policies/ }));
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Public bot endpoint exposed enabled' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Turn off' }));
    expect(await screen.findByText('Public bot endpoint exposed is off.')).toBeInTheDocument();
    expect(update).toHaveBeenCalledWith('AZURE_BOT_PUBLIC_ENDPOINT', false);
  });

  it('shows only findings scoped to this artifact in the Findings tab', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({
      items: [buildFinding(), buildFinding({ id: 'finding-2', displayId: 'AIF-002', artifactId: 'other-artifact' })],
      page: 0,
      size: 200,
      total: 2,
    });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);
    await screen.findByText('claims-triage-agent45800');

    fireEvent.click(screen.getByRole('button', { name: /^Findings/ }));
    expect(await screen.findByText('AIF-001')).toBeInTheDocument();
    expect(screen.queryByText('AIF-002')).not.toBeInTheDocument();
  });

  it('shows connected resources in the Relationships tab', async () => {
    mockElementDimensionsForReactFlow();
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({
      nodes: [
        buildArtifact(),
        buildArtifact({ id: 'artifact-2', name: 'claims-model', artifactType: 'AI_MODEL', nativeKind: 'AZURE_OPENAI_DEPLOYMENT' }),
      ],
      edges: [{
        id: 'edge-1',
        relationshipType: 'INVOKES_MODEL',
        sourceArtifactId: 'artifact-1',
        sourceName: 'claims-triage-agent45800',
        targetArtifactId: 'artifact-2',
        targetName: 'claims-model',
        attributes: {},
      }],
      truncated: false,
    });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);
    await screen.findByText('claims-triage-agent45800');

    fireEvent.click(screen.getByRole('button', { name: /^Relationships/ }));
    expect(await screen.findByText('claims-model')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'AI artifact dependency graph' })).toBeInTheDocument();
  });

  it('requests only the definition graph and offers no runtime controls', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    const graph = vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });
    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);
    await screen.findByText('claims-triage-agent45800');
    fireEvent.click(screen.getByRole('button', { name: /^Relationships/ }));
    expect(await screen.findByText('No active relationships observed for this asset.')).toBeInTheDocument();
    expect(graph).toHaveBeenCalledWith('artifact-1', 2);
    expect(screen.queryByLabelText('Show runtime activity')).not.toBeInTheDocument();
    expect(screen.queryByText('Activity evidence')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'View executions' })).not.toBeInTheDocument();
  });

  it('reports a failed graph request instead of showing no relationships', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockRejectedValue(new Error('graph unavailable'));
    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);
    await screen.findByText('claims-triage-agent45800');
    fireEvent.click(screen.getByRole('button', { name: /^Relationships/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Connected resources could not be loaded.');
    expect(screen.queryByText('No active relationships observed for this asset.')).not.toBeInTheDocument();
  });

  it('shows ownership details for the artifact', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact({
      ownership: { ownershipStatus: 'OWNED', ownerTeamId: 'team-1', ownerTeam: 'Data Platform', ownerSource: 'MANUAL', inheritanceDepth: 0 },
    }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);
    await screen.findByText('claims-triage-agent45800');

    expect(screen.getAllByText('Data Platform').length).toBeGreaterThan(0);
    expect(screen.getByText('Assignment: Direct')).toBeInTheDocument();
    // There is no free-text owner confirmation; the owner is assigned through ownership.
    expect(screen.queryByLabelText('Accountable owner')).not.toBeInTheDocument();
  });

  it('canonicalArtifactUsesAssignmentDialog', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact({
      ownership: { ownershipStatus: 'OWNED', ownerTeam: 'Payments', ownerTeamId: 'team-1' },
    }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });
    vi.spyOn(api, 'listOwnershipTeams').mockResolvedValue([{ id: 'team-1', name: 'Payments', parentTeamId: null, ticketAssignmentGroup: null, status: 'ACTIVE', version: 1 }]);
    const preview = vi.spyOn(api, 'previewSubjectManualAssignment').mockResolvedValue({ subjectId: 'subject-1', currentTeamId: null, currentStatus: 'UNOWNED', directFindings: 2, affectedFindings: 2, wouldChange: false, alreadyEffective: true, blockedByDirectClaim: false, conflict: false });
    const assign = vi.spyOn(api, 'createSubjectManualAssignment');

    renderWithProviders(
      <ActorContextState.Provider value={{ creator: false, principal: 'a@example.test', userId: 'u-1', tenantId: 't-1', tenantName: 'Acme', roles: ['ROLE_TENANT_ADMIN'] }}>
        <AiAssetDetailPage artifactId="artifact-1" />
      </ActorContextState.Provider>
    );
    await screen.findByText('claims-triage-agent45800');

    // The resolved team replaces the legacy owner fields and the free-text confirm control.
    expect(await screen.findByRole('region', { name: 'Ownership' })).toHaveTextContent('Payments');
    expect(screen.queryByLabelText('Accountable owner')).not.toBeInTheDocument();
    expect(screen.queryByText('Owner state')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Assign owner' }));
    const dialog = await screen.findByRole('dialog', { name: 'Assign owner' });
    fireEvent.change(await within(dialog).findByLabelText('Owner team'), { target: { value: 'team-1' } });
    fireEvent.change(within(dialog).getByLabelText('Reason (required)'), { target: { value: 'Owned by payments' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    await waitFor(() => expect(preview).toHaveBeenCalledWith('AI_ARTIFACT', 'artifact-1', 'team-1'));
    expect(assign).not.toHaveBeenCalled();
  });

  it('linksTheInheritedOwnerToTheContainingSystem', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact({
      systemIds: ['system-a', 'system-b'],
      ownership: {
        ownershipStatus: 'OWNED', ownerTeam: 'Payments', ownerTeamId: 'team-1',
        inheritanceDepth: 1, originSubjectId: 'subject-sys', originSystemId: 'system-a', originSystemName: 'Claims Platform',
        originSystemRootArtifactId: 'root-artifact-1',
      },
    }));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });
    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);
    await screen.findByText('claims-triage-agent45800');

    const note = await screen.findByTestId('ai-ownership-assignment');
    expect(note).toHaveTextContent('Inherited (1 level up) from the containing system Claims Platform');
    expect(within(note).getByRole('link', { name: 'Claims Platform' })).toHaveAttribute('href', '/inventory/ai/root-artifact-1');
    // Only the one system the owner came from is named, not every system the artifact belongs to.
    expect(note).not.toHaveTextContent('system-b');
  });


  it('shows a not-found state for an unknown artifact', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockRejectedValue(new ApiError('not found', 404));
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="does-not-exist" />);

    expect(await screen.findByText(/could not be found/)).toBeInTheDocument();
  });

  it('distinguishes a failed asset lookup from a missing asset and offers retry', async () => {
    const getArtifact = vi.spyOn(api, 'getAiSecurityArtifact').mockRejectedValueOnce(new Error('boom')).mockResolvedValue(buildArtifact());
    vi.spyOn(api, 'listAiGridPolicyDetails').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);

    expect(await screen.findByRole('alert')).toHaveTextContent('This AI asset could not be loaded.');
    expect(screen.queryByText(/could not be found/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('claims-triage-agent45800')).toBeInTheDocument();
    expect(getArtifact).toHaveBeenCalledTimes(2);
  });

  it('reports failed policy and finding sources instead of an empty tab, and links policy names', async () => {
    vi.spyOn(api, 'getAiSecurityArtifact').mockResolvedValue(buildArtifact());
    const listPolicies = vi.spyOn(api, 'listAiGridPolicyDetails').mockRejectedValueOnce(new Error('boom')).mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'listAiSecurityFindings').mockRejectedValue(new Error('boom'));
    vi.spyOn(api, 'getAiSecurityGraph').mockResolvedValue({ nodes: [], edges: [], truncated: false });

    renderWithProviders(<AiAssetDetailPage artifactId="artifact-1" />);
    await screen.findByText('claims-triage-agent45800');

    fireEvent.click(await screen.findByRole('button', { name: /^Findings—/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Findings could not be loaded.');
    expect(screen.queryByText('No findings are currently attached to this AI asset.')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /^Policies/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Policies could not be loaded.');
    expect(screen.queryByText('No policies currently cover this artifact type.')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry policies' }));
    const policyLink = await screen.findByRole('link', { name: 'Public bot endpoint exposed' });
    expect(policyLink).toHaveAttribute('href', '/policies/AZURE_BOT_PUBLIC_ENDPOINT');
    expect(listPolicies).toHaveBeenCalledTimes(2);
  });
});
