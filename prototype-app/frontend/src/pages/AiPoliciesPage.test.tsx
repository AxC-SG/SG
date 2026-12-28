import { screen, fireEvent, waitFor, within } from '@testing-library/react';
import { Route, Routes, useParams } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import type { AiGridPolicy } from '../features/ai-security/types';
import { renderWithProviders } from '../test/test-utils';
import { AiPoliciesPage } from './AiPoliciesPage';
import { AiPolicyDetailPage } from './AiPolicyDetailPage';
import { ActorContextState } from '../features/auth/context';

function PolicyDetailRoute() {
  const params = useParams<{ policyId: string }>();
  return <AiPolicyDetailPage policyId={decodeURIComponent(params.policyId ?? '')} />;
}

function renderPoliciesPage() {
  return renderWithProviders(
    <Routes>
      <Route path="/policies" element={<AiPoliciesPage />} />
      <Route path="/policies/:policyId" element={<PolicyDetailRoute />} />
    </Routes>,
    { route: '/policies' }
  );
}

function buildPolicy(overrides: Partial<AiGridPolicy> = {}): AiGridPolicy {
  return {
    policyId: 'AGCF-AWS-001',
    version: '1.0.0',
    name: 'Public knowledge-base S3 source',
    severity: 'CRITICAL',
    lifecycle: 'PUBLISHED',
    workflowClass: 'POSTURE_FINDING',
    selection: 'ENABLED',
    controlObjectiveId: 'AGCF-OBJ-AWS-001',
    provider: 'AWS',
    evaluationMode: 'ARTIFACT_FACTS',
    artifactTypesJson: '["AI_AGENT"]',
    requiredResourceFamiliesJson: '["BEDROCK"]',
    baseEvidenceTiersJson: '["E0"]',
    conditionalCapabilitiesJson: '[]',
    requiredCapabilitiesJson: '["BEDROCK_KNOWLEDGE_BASES"]',
    frameworkMappingsJson: '[]',
    readiness: 'READY',
    failedArtifacts: 1,
    totalArtifacts: 3,
    openFindings: 1,
    ...overrides,
  };
}

describe('AiPoliciesPage', () => {
  beforeEach(() => {
    vi.spyOn(api, 'getAiRuntimeTelemetryReadiness').mockResolvedValue({
      windowStart: '2026-01-01T00:00:00Z', windowEnd: '2026-01-15T00:00:00Z', windowDays: 14,
      minimumFillRate: 0.95, minimumAgentCorrelationRate: 0.9, minimumVersionCorrelationRate: 0.8,
      minimumExecutionsPerProvider: 100, minimumVersionApplicableExecutions: 50,
      available: true, program2EntryGateMet: false, blockers: [], providers: [],
    });
    vi.spyOn(api, 'getLatestAiGridAssessmentStates').mockResolvedValue([]);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders one row per policy with governed metadata and artifact coverage', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy()]);
    renderPoliciesPage();

    expect(await screen.findByText('Public knowledge-base S3 source')).toBeInTheDocument();
    expect(screen.getByText('CRITICAL')).toBeInTheDocument();
    expect(screen.getByText('1 / 3')).toBeInTheDocument();
    expect(screen.getByText('Ai Agent')).toBeInTheDocument();
    expect(screen.getByText('aws')).toBeInTheDocument();
  });

  it('shows one logo per linked framework and names it on hover', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy({ frameworkMappingsJson: JSON.stringify([
      { framework: 'OWASP_GENAI_LLM_TOP_10', frameworkVersion: '2026', controlId: 'LLM02' },
      { framework: 'OWASP_GENAI_LLM_TOP_10', frameworkVersion: '2026', controlId: 'LLM03' },
      { framework: 'OWASP_AGENTIC_TOP_10', frameworkVersion: '2026', controlId: 'ASI01' },
    ]) }), buildPolicy({ policyId: 'NONE', name: 'Unmapped' })]);
    renderPoliciesPage();

    expect(await screen.findByRole('img', { name: 'OWASP GenAI LLM Top 10 2026: LLM02, LLM03' }))
      .toHaveAttribute('title', 'OWASP GenAI LLM Top 10 2026: LLM02, LLM03');
    expect(screen.getByTitle('OWASP Top 10 for Agentic Applications 2026: ASI01')).toBeInTheDocument();
    const counts = screen.getByRole('region', { name: 'Policies mapped to each framework' });
    expect(within(counts).getAllByText('policy mapped')).toHaveLength(2);
    expect(within(counts).getByText('OWASP GenAI LLM Top 10 2026')).toBeInTheDocument();
    expect(within(counts).getByText('policy not mapped')).toBeInTheDocument();
  });

  it('renders legacy catalog policies that have no provider instead of crashing', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([
      buildPolicy(),
      buildPolicy({ policyId: 'AWS_BEDROCK_WEAK_GUARDRAIL', name: 'Legacy weak guardrail', provider: null }),
    ]);
    renderPoliciesPage();

    expect(await screen.findByText('Legacy weak guardrail')).toBeInTheDocument();
    expect(screen.getByText('Public knowledge-base S3 source')).toBeInTheDocument();
    expect(screen.queryByText('Framework risk coverage')).not.toBeInTheDocument();
  });

  it('navigates to the policy detail page when a row is clicked', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy()]);
    vi.spyOn(api, 'getAiGridPolicyDetail').mockResolvedValue({
      id: 'AGCF-AWS-001', version: '1.0.0', name: 'Public knowledge-base S3 source', severity: 'CRITICAL',
      artifactTypes: [], requiredResourceFamilies: [], description: 'Block public access and restrict the bucket policy.',
      remediation: 'Block public access and restrict the bucket policy.', enabled: true,
      lifecycle: 'PUBLISHED',
      openFindings: 0, lifetimeFindings: 0, lastEvaluatedAt: null, decisionCoverage: 1, decisionCoverageThreshold: 1,
      decisionCoverageStatus: 'PASS', evaluatedArtifacts: 1, noDecisionCount: 0,
    });
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    renderPoliciesPage();

    const nameCell = await screen.findByText('Public knowledge-base S3 source');
    fireEvent.click(nameCell.closest('tr')!);

    expect((await screen.findAllByText(/Block public access/)).length).toBeGreaterThan(0);
    expect(screen.getByRole('heading', { name: 'Public knowledge-base S3 source' })).toBeInTheDocument();
  });

  it('renders one policy list and opens metadata in the policy overview', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([
      buildPolicy({
        policyId: 'AGCF-AWS-013', name: 'Sensitive-data agent lacks PII guardrail',
        conditionalCapabilitiesJson: '["MACIE_CLASSIFICATION"]',
        frameworkMappingsJson: JSON.stringify([{ framework: 'OWASP_GENAI_LLM_TOP_10', frameworkVersion: '2026', controlId: 'LLM02', mappingType: 'DIRECT', rationale: 'PII guardrail reduces sensitive disclosure.' }]),
      }),
      buildPolicy({ policyId: 'AGCF-AZR-001', name: 'Azure public network access', provider: 'AZURE' }),
    ]);
    vi.spyOn(api, 'getAiGridPolicyDetail').mockResolvedValue({
      id: 'AGCF-AWS-013', version: '1.0.0', name: 'Sensitive-data agent lacks PII guardrail', severity: 'CRITICAL',
      artifactTypes: [], requiredResourceFamilies: [], description: 'Require a PII guardrail.',
      remediation: 'Attach a PII guardrail.', enabled: true,
      lifecycle: 'PUBLISHED',
      openFindings: 0, lifetimeFindings: 0, lastEvaluatedAt: null, decisionCoverage: 1, decisionCoverageThreshold: 1,
      decisionCoverageStatus: 'PASS', evaluatedArtifacts: 1, noDecisionCount: 0,
    });
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 200, total: 0 });
    renderPoliciesPage();

    await screen.findByText('Sensitive-data agent lacks PII guardrail');
    // Policies from all providers share one table; provider is shown in its column.
    expect(screen.queryByRole('heading', { name: 'AWS policies' })).not.toBeInTheDocument();
    expect(screen.getAllByRole('columnheader')).toHaveLength(9);
    expect(screen.getByRole('checkbox', { name: 'Select Sensitive-data agent lacks PII guardrail' })).toBeInTheDocument();
    // A conditional-capability policy is flagged, but metadata is no longer inline.
    expect(screen.getByText(/needs capability/)).toBeInTheDocument();
    expect(screen.queryByText('Required connector capabilities')).not.toBeInTheDocument();

    fireEvent.click(screen.getByText('Sensitive-data agent lacks PII guardrail').closest('tr')!);

    expect(await screen.findByText('Required connector capabilities')).toBeInTheDocument();
    expect(screen.getByText('DIRECT')).toBeInTheDocument();
    expect(screen.getByText('PII guardrail reduces sensitive disclosure.')).toBeInTheDocument();
  });

  it('shows customer-facing assessment states without treating out-of-scope subjects as unknown', async () => {
    vi.mocked(api.getLatestAiGridAssessmentStates).mockResolvedValue([{
      policyId: 'AGCF-AWS-001', policyVersion: '1.0.0', pass: 1, fail: 0, unknown: 0, notAssessed: 2,
    }]);
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy()]);
    renderPoliciesPage();

    expect(await screen.findByText('Pass 1')).toBeInTheDocument();
    expect(screen.getByText('Not assessed 2')).toBeInTheDocument();
    expect(screen.queryByText(/Unknown 2/)).not.toBeInTheDocument();
  });

  it('says when a rule found no matching resource', async () => {
    vi.mocked(api.getLatestAiGridAssessmentStates).mockResolvedValue([{
      policyId: 'AGCF-AWS-001', policyVersion: '1.0.0', pass: 0, fail: 0, unknown: 0, notAssessed: 0, noMatchingResource: true,
    }]);
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy()]);
    renderPoliciesPage();

    expect(await screen.findByText('Not assessed: no matching resource found')).toBeInTheDocument();
  });

  it('does not request or show runtime telemetry readiness', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy()]);
    renderPoliciesPage();
    await screen.findByText(buildPolicy().name);
    expect(api.getAiRuntimeTelemetryReadiness).not.toHaveBeenCalled();
    expect(screen.queryByText('Runtime telemetry gate')).not.toBeInTheDocument();
  });

  it('links each policy name to its detail page', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy()]);
    renderPoliciesPage();

    const link = await screen.findByRole('link', { name: 'Public knowledge-base S3 source' });
    expect(link).toHaveAttribute('href', '/policies/AGCF-AWS-001');
    expect(screen.getByRole('region', { name: 'Policies' })).toBeInTheDocument();
    expect(screen.getByText('Showing 1–1 of 1 policy')).toBeInTheDocument();
  });

  it('shows a load failure with Retry and recovers', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockRejectedValueOnce(new Error('down')).mockResolvedValueOnce([buildPolicy()]);
    renderPoliciesPage();

    expect(await screen.findByText('AI Security policies could not be loaded.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('link', { name: 'Public knowledge-base S3 source' })).toBeInTheDocument();
  });

  it('distinguishes an empty catalog from a filtered-empty list', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([]);
    const empty = renderPoliciesPage();
    expect(await screen.findByText('No policies are available to this tenant yet.')).toBeInTheDocument();
    expect(screen.queryByText('No policies match the current filters.')).not.toBeInTheDocument();
    empty.unmount();

    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy()]);
    renderPoliciesPage();
    await screen.findByRole('link', { name: 'Public knowledge-base S3 source' });
    fireEvent.change(screen.getByLabelText('Search policies'), { target: { value: 'nothing-matches' } });
    expect(screen.getByText('No policies match the current filters.')).toBeInTheDocument();
    const chips = screen.getByRole('group', { name: 'Active policy filters' });
    expect(within(chips).getByText('nothing-matches')).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' })[0]);
    expect(screen.getByRole('link', { name: 'Public knowledge-base S3 source' })).toBeInTheDocument();
  });

  function renderAsAdmin() {
    return renderWithProviders(
      <ActorContextState.Provider value={{ creator: false, principal: 'a', userId: 'u', tenantId: 't', tenantName: 'T', roles: ['ROLE_TENANT_ADMIN'] }}>
        <AiPoliciesPage />
      </ActorContextState.Provider>,
      { route: '/policies' },
    );
  }

  it('confirms turning a policy off with the number of findings it defers', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy({ openFindings: 3 })]);
    const update = vi.spyOn(api, 'setAiGridPolicyEnabled').mockResolvedValue({ policyId: 'AGCF-AWS-001', enabled: false, affectedFindings: 3 });
    renderAsAdmin();

    const toggle = await screen.findByRole('checkbox', { name: 'Public knowledge-base S3 source enabled' });
    fireEvent.click(toggle);
    const dialog = await screen.findByRole('dialog', { name: 'Turn this policy off?' });
    expect(within(dialog).getByText(/Its 3 open findings will be deferred/)).toBeInTheDocument();
    expect(update).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(update).not.toHaveBeenCalled();

    fireEvent.click(toggle);
    fireEvent.click(await screen.findByRole('button', { name: 'Turn off' }));
    expect(await screen.findByText(/is off\. 3 findings were deferred\./)).toBeInTheDocument();
    expect(update).toHaveBeenCalledWith('AGCF-AWS-001', false);
  });

  it('turns a policy on without asking and reports a rejected change', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([buildPolicy({ selection: 'DISABLED', openFindings: 0 })]);
    const update = vi.spyOn(api, 'setAiGridPolicyEnabled').mockRejectedValue(new Error('denied'));
    renderAsAdmin();

    const toggle = await screen.findByRole('checkbox', { name: 'Public knowledge-base S3 source enabled' });
    expect(toggle).not.toBeChecked();
    fireEvent.click(toggle);
    expect(await screen.findByText('The policy could not be turned on. Its previous state is unchanged.')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(update).toHaveBeenCalledWith('AGCF-AWS-001', true);
  });

  it('filters rows by severity pill and by search text', async () => {
    vi.spyOn(api, 'listAiGridPolicies').mockResolvedValue([
      buildPolicy(),
      buildPolicy({ policyId: 'AGCF-AZR-001', name: 'Unauthenticated action-group Lambda URL', severity: 'HIGH', provider: 'AZURE' }),
    ]);
    renderPoliciesPage();

    expect(await screen.findByText('Public knowledge-base S3 source')).toBeInTheDocument();
    expect(screen.getByText('Unauthenticated action-group Lambda URL')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'High' }));
    expect(screen.queryByText('Public knowledge-base S3 source')).not.toBeInTheDocument();
    expect(screen.getByText('Unauthenticated action-group Lambda URL')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'All' }));
    fireEvent.change(screen.getByPlaceholderText('Search policies'), { target: { value: 'knowledge-base' } });
    expect(screen.getByText('Public knowledge-base S3 source')).toBeInTheDocument();
    expect(screen.queryByText('Unauthenticated action-group Lambda URL')).not.toBeInTheDocument();
  });
});
