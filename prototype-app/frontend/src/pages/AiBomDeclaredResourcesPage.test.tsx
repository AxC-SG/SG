import { screen, fireEvent, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import type { AiBomDeclaredResource, BomSetupAction } from '../api/client';
import { renderWithProviders } from '../test/test-utils';
import { AiBomDeclaredResourcesPage } from './AiBomDeclaredResourcesPage';

const navigateMock = vi.fn();

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom');
  return {
    ...actual,
    useNavigate: () => navigateMock,
  };
});

function buildResource(overrides: Partial<AiBomDeclaredResource> = {}): AiBomDeclaredResource {
  return {
    id: 'resource-1',
    sourceId: 'source-1',
    bomId: 'bom-1',
    bomComponentId: 'component-1',
    resourceKind: 'MODEL',
    name: 'llama-3',
    version: '3.1',
    identityKind: 'VERSIONED_IDENTIFIER',
    identityValue: 'llama-3@3.1',
    deploymentState: 'UNVERIFIED',
    linkedArtifactId: null,
    linkMethod: null,
    linkReviewedBy: null,
    linkReviewedAt: null,
    proposedArtifactId: null,
    proposedBy: null,
    proposedAt: null,
    firstDeclaredAt: '2026-08-01T00:00:00Z',
    lastDeclaredAt: '2026-08-01T00:00:00Z',
    ...overrides,
  };
}

function buildSetupAction(overrides: Partial<BomSetupAction> = {}): BomSetupAction {
  return {
    category: 'UNLINKED',
    priority: 'MEDIUM',
    title: 'Unverified declared resource: llama-3',
    detail: 'This declared resource has not been matched to a real deployment yet.',
    evidenceId: 'resource-1',
    ...overrides,
  };
}

describe('AiBomDeclaredResourcesPage', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    navigateMock.mockReset();
  });

  it('renders coverage setup actions and declared resources', async () => {
    vi.spyOn(api, 'listAiBomSetupActions').mockResolvedValue([buildSetupAction()]);
    vi.spyOn(api, 'listAiBomDeclaredResources').mockResolvedValue([buildResource()]);

    renderWithProviders(<AiBomDeclaredResourcesPage />, { route: '/inventory/ai/declared-resources' });

    expect(await screen.findByText('Unverified declared resource: llama-3')).toBeInTheDocument();
    expect(screen.getAllByText('llama-3').length).toBeGreaterThan(0);
  });

  it('links setup actions and declared resources to the declared resource detail page', async () => {
    vi.spyOn(api, 'listAiBomSetupActions').mockResolvedValue([buildSetupAction()]);
    vi.spyOn(api, 'listAiBomDeclaredResources').mockResolvedValue([buildResource()]);

    renderWithProviders(<AiBomDeclaredResourcesPage />, { route: '/inventory/ai/declared-resources' });

    expect(await screen.findByRole('link', { name: 'Unverified declared resource: llama-3' }))
      .toHaveAttribute('href', '/inventory/ai/declared-resources/resource-1');
    expect(await screen.findByRole('link', { name: 'llama-3' })).toHaveAttribute('href', '/inventory/ai/declared-resources/resource-1');
  });

  it('shows an empty state when nothing has been declared', async () => {
    vi.spyOn(api, 'listAiBomSetupActions').mockResolvedValue([]);
    vi.spyOn(api, 'listAiBomDeclaredResources').mockResolvedValue([]);

    renderWithProviders(<AiBomDeclaredResourcesPage />, { route: '/inventory/ai/declared-resources' });

    expect(await screen.findByText('No AI-BOM has declared a model or dataset yet.')).toBeInTheDocument();
    expect(screen.getByText('No outstanding AI-BOM coverage work.')).toBeInTheDocument();
  });
  it('reports failed setup actions and resources instead of showing them as empty', async () => {
    const actions = vi.spyOn(api, 'listAiBomSetupActions').mockRejectedValue(new Error('down'));
    vi.spyOn(api, 'listAiBomDeclaredResources').mockRejectedValue(new Error('down'));

    renderWithProviders(<AiBomDeclaredResourcesPage />, { route: '/inventory/ai/declared-resources' });

    expect(await screen.findByText('Coverage setup actions could not be loaded.')).toBeInTheDocument();
    expect(screen.getByText('Declared resources could not be loaded.')).toBeInTheDocument();
    expect(screen.queryByText('No outstanding AI-BOM coverage work.')).not.toBeInTheDocument();
    expect(screen.queryByText('No AI-BOM has declared a model or dataset yet.')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry setup actions' }));
    await waitFor(() => expect(actions).toHaveBeenCalledTimes(2));
  });

  it('declaredResourceShowsLinkedArtifactOwner and unlinkedDeclaredResourceShowsReason', async () => {
    vi.spyOn(api, 'listAiBomSetupActions').mockResolvedValue([]);
    vi.spyOn(api, 'listAiBomDeclaredResources').mockResolvedValue([
      buildResource({ id: 'linked', name: 'linked-model', deploymentState: 'LINKED', linkedArtifactId: 'artifact-1', ownership: {
        authorityState: 'CANONICAL', authorityDomain: 'AI_GRID', ownershipStatus: 'OWNED', ownerTeam: 'Payments' } }),
      buildResource({ id: 'unlinked', name: 'unlinked-model', ownership: {
        authorityState: 'CANONICAL', authorityDomain: 'AI_GRID', ownershipStatus: 'UNOWNED', reason: 'not linked to an AI artifact' } }),
    ]);
    renderWithProviders(<AiBomDeclaredResourcesPage />);
    expect(await screen.findByText('linked-model')).toBeInTheDocument();
    expect(screen.getByText('Payments')).toBeInTheDocument();
    expect(screen.getByText('not linked to an AI artifact')).toBeInTheDocument();
  });

  it('shows no owner columns while the AI read wave is off', async () => {
    vi.spyOn(api, 'listAiBomSetupActions').mockResolvedValue([]);
    vi.spyOn(api, 'listAiBomDeclaredResources').mockResolvedValue([buildResource({ name: 'plain-model' })]);
    renderWithProviders(<AiBomDeclaredResourcesPage />);
    expect(await screen.findByText('plain-model')).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Owner team' })).not.toBeInTheDocument();
  });
});
