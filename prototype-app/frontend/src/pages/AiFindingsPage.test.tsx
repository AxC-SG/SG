import { screen, fireEvent, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import type { AiSecurityFinding } from '../features/ai-security/types';
import { buildFinding as buildVulnerabilityFinding, findingPageOf } from '../test/fixtures';
import { renderWithProviders } from '../test/test-utils';
import { AiFindingsPage } from './AiFindingsPage';

const navigateMock = vi.fn();

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom');
  return {
    ...actual,
    useNavigate: () => navigateMock,
  };
});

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
    evidence: {},
    reviewDisposition: 'UNREVIEWED',
    firstObservedAt: '2026-08-04T15:22:15Z',
    lastObservedAt: '2026-08-05T15:22:15Z',
    resolvedAt: null,
    ...overrides,
  };
}

describe('AiFindingsPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    navigateMock.mockReset();
  });

  it('combines provider, state and trimmed subscription with existing deep-link scope', async () => {
    const list = vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [buildFinding()], page: 0, size: 100, total: 1 });
    vi.spyOn(api, 'listAiActionQueue').mockResolvedValue([]);
    const route = '/findings/ai?policyId=policy-1&severity=HIGH&nativeKind=AZURE_RAI_POLICY';
    renderWithProviders(<AiFindingsPage />, { route });
    await screen.findByText('AIF-101B8AF0');
    fireEvent.change(screen.getByLabelText('Cloud provider'), { target: { value: 'AZURE' } });
    fireEvent.change(screen.getByLabelText('Finding status'), { target: { value: 'SUPPRESSED_BY_POLICY' } });
    fireEvent.change(screen.getByLabelText('Azure subscription'), { target: { value: '  subscription-123  ' } });
    await waitFor(() => expect(list).toHaveBeenLastCalledWith('policy-1', 'SUPPRESSED_BY_POLICY', 0, 100, 'AZURE', 'subscription-123', 'HIGH', 'AZURE_RAI_POLICY'));
    fireEvent.click(await screen.findByText('AIF-101B8AF0'));
    expect(navigateMock).toHaveBeenCalledWith(`/findings/ai/finding-1?returnTo=${encodeURIComponent(route)}`);
  });

  it('uses undefined for All states and All providers without clearing URL scope', async () => {
    const list = vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 100, total: 0 });
    vi.spyOn(api, 'listAiActionQueue').mockResolvedValue([]);
    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai?policyId=policy-1' });
    await screen.findByText('No matching AI findings');
    fireEvent.change(screen.getByLabelText('Finding status'), { target: { value: '' } });
    await waitFor(() => expect(list).toHaveBeenLastCalledWith('policy-1', undefined, 0, 100, undefined, undefined, undefined, undefined));
  });

  it('retains the vulnerability kind and AI-software scope when selecting All states', async () => {
    const list = vi.spyOn(api, 'listFindings').mockResolvedValue(findingPageOf([]));
    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai/vulnerabilities' });
    await screen.findByText('No matching software vulnerabilities');
    fireEvent.change(screen.getByLabelText('Finding status'), { target: { value: '' } });
    await waitFor(() => expect(list).toHaveBeenLastCalledWith({ findingKind: ['VULNERABILITY'], aiSoftware: true, status: undefined, limit: 100 }));
    expect(screen.queryByLabelText('Cloud provider')).not.toBeInTheDocument();
  });

  it('navigates to the AI finding detail page when a row is clicked', async () => {
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({
      items: [buildFinding()],
      page: 0,
      size: 100,
      total: 1,
    });

    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai' });

    fireEvent.click(await screen.findByText('AIF-101B8AF0'));

    await waitFor(() => expect(navigateMock).toHaveBeenCalledWith('/findings/ai/finding-1?returnTo=%2Ffindings%2Fai'));
  });

  it('reads severity and nativeKind filters from the URL when arriving from the severity grid', async () => {
    const listFindings = vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({
      items: [buildFinding()],
      page: 0,
      size: 100,
      total: 1,
    });

    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai?severity=HIGH&nativeKind=AWS_BEDROCK_GUARDRAIL' });

    await screen.findByText('AIF-101B8AF0');

    await waitFor(() => expect(listFindings).toHaveBeenCalledWith(
      undefined,
      'OPEN',
      0,
      100,
      undefined,
      undefined,
      'HIGH',
      'AWS_BEDROCK_GUARDRAIL',
    ));
  });

  it('shows an empty state when no findings match the filters', async () => {
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 100, total: 0 });

    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai' });

    expect(await screen.findByText('No matching AI findings')).toBeInTheDocument();
  });

  it('navigates to the Software Vulnerabilities tab route when clicked', async () => {
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 100, total: 0 });

    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai' });

    fireEvent.click(await screen.findByText('Software Vulnerabilities'));

    expect(navigateMock).toHaveBeenCalledWith('/findings/ai/vulnerabilities');
  });

  it('renders findings affecting a declared AI resource on the Software Vulnerabilities tab', async () => {
    const listFindings = vi.spyOn(api, 'listFindings').mockResolvedValue(findingPageOf([
      buildVulnerabilityFinding({
        id: 'finding-2',
        displayId: 'F-000002',
        affectedAiResources: [{ id: 'resource-1', name: 'llama-3', resourceKind: 'MODEL' }],
      }),
    ]));

    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai/vulnerabilities' });

    expect(await screen.findByText('F-000002')).toBeInTheDocument();
    expect(screen.getByText('llama-3')).toBeInTheDocument();
    expect(listFindings).toHaveBeenCalledWith(expect.objectContaining({
      findingKind: ['VULNERABILITY'],
      aiSoftware: true,
    }));
  });

  it('marks malicious AI software and names its class', async () => {
    vi.spyOn(api, 'listFindings').mockResolvedValue(findingPageOf([
      buildVulnerabilityFinding({
        id: 'finding-3', displayId: 'F-000003', vulnerabilityId: 'MAL-2026-1234', packageName: 'litellm',
        severity: 'CRITICAL', malicious: true, aiSoftwareClass: 'AI_GATEWAY', affectedAiResources: [],
      }),
    ]));

    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai/vulnerabilities' });

    expect(await screen.findByText('F-000003')).toBeInTheDocument();
    expect(screen.getByText('Malicious')).toHaveAttribute('title', expect.stringContaining('do not upgrade'));
    expect(screen.getByText('AI gateway or builder')).toBeInTheDocument();
  });
  it('rendersTheActionQueueOwnerFromTheEnvelope', async () => {
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [buildFinding()], page: 0, size: 100, total: 1 });
    const row = (id: string, ownership: unknown) => ({
      id, kind: 'POLICY_FINDING' as const, title: `Action ${id}`, severity: 'HIGH', priority: 80, owner: 'UNOWNED', provider: 'AWS',
      accountId: '111', remediation: 'Fix', confidence: null, lastObservedAt: '2026-08-05T00:00:00Z', ownership,
    });
    vi.spyOn(api, 'listAiActionQueue').mockResolvedValue([
      row('a', { ownershipStatus: 'OWNED', ownerTeam: 'Payments' }),
      row('b', { ownershipStatus: 'CONFLICT' }),
      row('c', { ownershipStatus: 'UNOWNED' }),
    ] as never);
    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai' });

    const queue = (await screen.findByText('Action a')).closest('table') as HTMLElement;
    expect(queue).toHaveTextContent('Payments');
    expect(queue).toHaveTextContent('Ownership conflict');
    expect(queue).toHaveTextContent('No owner team');
    // The bare legacy token is never shown.
    expect(queue).not.toHaveTextContent('UNOWNED');
  });

  it('reports an action queue failure with retry instead of claiming nothing needs review', async () => {
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [buildFinding()], page: 0, size: 100, total: 1 });
    const queue = vi.spyOn(api, 'listAiActionQueue').mockRejectedValue(new Error('down'));

    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai' });

    expect(await screen.findByText('The action queue could not be loaded.')).toBeInTheDocument();
    expect(screen.queryByText('No AI actions require review.')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry action queue' }));
    await waitFor(() => expect(queue).toHaveBeenCalledTimes(2));
  });

  it('offers retry when AI findings fail to load', async () => {
    const list = vi.spyOn(api, 'listAiSecurityFindings').mockRejectedValue(new Error('down'));
    vi.spyOn(api, 'listAiActionQueue').mockResolvedValue([]);

    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai' });

    expect(await screen.findByText('AI findings could not be loaded.')).toBeInTheDocument();
    expect(screen.queryByText('No matching AI findings')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry AI findings' }));
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
  });

  it('shows resource health apart from findings and reports a load failure', async () => {
    const health = vi.spyOn(api, 'listAiHealthProblems').mockRejectedValueOnce(new Error('down')).mockResolvedValue([{
      policyId: 'AGCF-AWS-003', title: 'Bedrock agent is not working', artifactId: 'artifact-9', resourceName: 'Claims agent',
      nativeKind: 'AWS_BEDROCK_AGENT', provider: 'AWS', region: 'us-east-1', observedAt: '2026-12-03T00:00:00Z',
    }]);
    const list = vi.spyOn(api, 'listAiSecurityFindings');
    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai?view=health' });
    fireEvent.click(await screen.findByRole('button', { name: 'Retry resource health' }));
    expect(await screen.findByRole('link', { name: 'Claims agent' })).toHaveAttribute('href', expect.stringContaining('artifact-9'));
    expect(screen.getByText('Bedrock agent is not working')).toBeInTheDocument();
    expect(health).toHaveBeenCalledTimes(2);
    expect(list).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Policy Violations' }));
    expect(navigateMock).toHaveBeenCalledWith('/findings/ai');
  });

  it('opens the resource health tab', async () => {
    vi.spyOn(api, 'listAiHealthProblems').mockResolvedValue([]);
    vi.spyOn(api, 'listAiSecurityFindings').mockResolvedValue({ items: [], page: 0, size: 100, total: 0 });
    vi.spyOn(api, 'listAiActionQueue').mockResolvedValue([]);
    renderWithProviders(<AiFindingsPage />, { route: '/findings/ai' });
    fireEvent.click(screen.getByRole('button', { name: 'Resource Health' }));
    expect(navigateMock).toHaveBeenCalledWith('/findings/ai?view=health');
  });
});
