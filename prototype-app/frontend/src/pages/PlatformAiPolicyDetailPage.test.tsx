import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import { buildCatalogPolicy } from '../features/ai-security/catalogPolicy.testdata';
import type { AiGridCatalogPolicyDetail } from '../features/ai-security/types';
import { renderWithProviders } from '../test/test-utils';
import { PlatformAiPolicyDetailPage } from './PlatformAiPolicyDetailPage';

function detail(version: string): AiGridCatalogPolicyDetail {
  return {
    policyId: 'AGCF-AGT-003', version, name: 'Agent has no guardrail', description: 'The agent runs without a guardrail.', severity: 'HIGH',
    lifecycle: 'PUBLISHED', catalogStatus: 'RELEASED', workflowClass: 'POSTURE_FINDING', controlObjectiveId: 'objective.guardrail',
    controlObjectiveName: null, securityIntent: `Intent of ${version}`, remediationIntent: null, remediation: 'Attach a guardrail.', provider: 'AWS',
    evaluationMode: 'ARTIFACT_FACTS', evaluationDefinition: { fact: 'guardrail' }, baseEvidenceTiers: [], requiredCapabilities: [], conditionalCapabilities: [],
    requiredRelationships: [], nativeKinds: ['AWS_BEDROCK_AGENT'], requiredFacts: [], parameterDefinitions: [],
    frameworkMappings: [{ framework: 'OWASP_AGENTIC_TOP_10', frameworkVersion: '2026', controlId: 'ASI02', mappingType: 'INFORMATIVE' }],
    packageDigest: 'abc', packageSourceRef: 'agcf/AGCF-AGT-003', governanceOwner: null, publishedAt: null, applicabilityNotes: null,
  };
}

describe('PlatformAiPolicyDetailPage', () => {
  beforeEach(() => {
    vi.spyOn(api, 'getPlatformAiGridPolicyDetail').mockImplementation((_id, version) => Promise.resolve(detail(version)));
    vi.spyOn(api, 'listPlatformAiGridPolicyVersions').mockResolvedValue([
      { version: '2.0.0', lifecycle: 'PUBLISHED', catalogStatus: 'RELEASED', publishedAt: '2026-12-01T00:00:00Z', createdAt: '2026-11-01T00:00:00Z', releaseNotes: 'Covers AgentCore', packageDigest: 'b' },
      { version: '1.0.0', lifecycle: 'SUPERSEDED', catalogStatus: 'RELEASED', publishedAt: '2026-10-01T00:00:00Z', createdAt: '2026-10-01T00:00:00Z', releaseNotes: null, packageDigest: 'a' },
    ]);
  });
  afterEach(() => vi.restoreAllMocks());

  it('shows the live definition and lets the owner read an earlier version', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([buildCatalogPolicy()]);
    renderWithProviders(<PlatformAiPolicyDetailPage policyId="AGCF-AGT-003" />);

    expect(await screen.findByText('Intent of 2.0.0')).toBeInTheDocument();
    expect(screen.getByText('Live')).toBeInTheDocument();
    expect(screen.getByText('ASI02 · Supporting (Legacy)')).toBeInTheDocument();
    expect(screen.getByText('Attach a guardrail.')).toBeInTheDocument();
    expect(await screen.findByText('Covers AgentCore')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'View version 1.0.0' }));
    expect(await screen.findByText('Intent of 1.0.0')).toBeInTheDocument();
  });

  it('pauses the policy for every tenant only after confirmation and a reason, then resumes it', async () => {
    const paused = buildCatalogPolicy({ paused: true, updatedBy: 'owner@example.test', changeReason: 'Wrong findings' });
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValueOnce([buildCatalogPolicy()])
      .mockResolvedValueOnce([paused]).mockResolvedValue([buildCatalogPolicy()]);
    const pause = vi.spyOn(api, 'setPlatformAiGridPoliciesPaused').mockResolvedValue([]);
    renderWithProviders(<PlatformAiPolicyDetailPage policyId="AGCF-AGT-003" />);

    fireEvent.click(await screen.findByRole('button', { name: 'Pause policy' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Pause this policy for every tenant?' }));
    expect(dialog.getByRole('button', { name: 'Pause policy' })).toBeDisabled();
    fireEvent.change(dialog.getByLabelText('Reason'), { target: { value: ' Wrong findings ' } });
    fireEvent.click(dialog.getByRole('button', { name: 'Pause policy' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Resume policy' }));
    expect(pause).toHaveBeenCalledWith(['AGCF-AGT-003'], true, 'Wrong findings');
    expect(screen.getByText(/Paused by owner@example.test/)).toHaveTextContent('Wrong findings');

    const resume = within(await screen.findByRole('dialog', { name: 'Resume this policy for every tenant?' }));
    fireEvent.change(resume.getByLabelText('Reason'), { target: { value: 'Fixed' } });
    fireEvent.click(resume.getByRole('button', { name: 'Resume policy' }));
    await waitFor(() => expect(pause).toHaveBeenLastCalledWith(['AGCF-AGT-003'], false, 'Fixed'));
    expect(await screen.findByRole('button', { name: 'Pause policy' })).toBeInTheDocument();
  });

  it('reports a rejected pause and offers no pause for a retired policy', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([buildCatalogPolicy()]);
    vi.spyOn(api, 'setPlatformAiGridPoliciesPaused').mockRejectedValue(new Error('down'));
    const page = renderWithProviders(<PlatformAiPolicyDetailPage policyId="AGCF-AGT-003" />);
    fireEvent.click(await screen.findByRole('button', { name: 'Pause policy' }));
    const dialog = within(await screen.findByRole('dialog'));
    fireEvent.change(dialog.getByLabelText('Reason'), { target: { value: 'Stop' } });
    fireEvent.click(dialog.getByRole('button', { name: 'Pause policy' }));
    expect(await screen.findByText('Agent has no guardrail could not be paused. Nothing was changed.')).toBeInTheDocument();
    page.unmount();

    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([buildCatalogPolicy({ lifecycle: 'RETIRED' })]);
    renderWithProviders(<PlatformAiPolicyDetailPage policyId="AGCF-AGT-003" />);
    expect(await screen.findByText('Retired')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Pause policy' })).not.toBeInTheDocument();
  });

  it('says that resuming a paused draft does not start it', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockResolvedValue([buildCatalogPolicy({ lifecycle: 'DRAFT', paused: true })]);
    renderWithProviders(<PlatformAiPolicyDetailPage policyId="AGCF-AGT-003" />);
    expect(await screen.findByText(/It is also paused, so it stays off when a release makes it live/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Resume policy' }));
    expect(await screen.findByText('It is a draft, so it is not running now. It stays off until a release makes it live.')).toBeInTheDocument();
  });

  it('separates a failed catalog load from an unknown policy', async () => {
    vi.spyOn(api, 'listPlatformAiGridPolicies').mockRejectedValueOnce(new Error('down')).mockResolvedValue([]);
    renderWithProviders(<PlatformAiPolicyDetailPage policyId="NOPE" />);
    expect(await screen.findByText('The policy catalog could not be loaded.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText(/was not found/)).toBeInTheDocument();
  });
});
