import { fireEvent, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import { renderWithProviders } from '../test/test-utils';
import { CbomPoliciesPage } from './CbomPoliciesPage';

describe('CbomPoliciesPage', () => {
  afterEach(() => vi.restoreAllMocks());

  it('splits CBOM and PQC policies into sections, one shown at a time', async () => {
    const rules = vi.spyOn(api, 'getCbomRuleConfiguration').mockRejectedValue(new Error('down'));
    vi.spyOn(api, 'getCbomPolicyProfile').mockRejectedValue(new Error('down'));
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockRejectedValue(new Error('down'));
    renderWithProviders(<CbomPoliciesPage />);

    // The top bar shows the page title; the page does not repeat it.
    expect(screen.queryByRole('heading', { name: 'CBOM & PQC Policies' })).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Rules' })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByText('The CBOM rules could not be loaded.')).toBeInTheDocument();
    expect(rules).toHaveBeenCalled();
    expect(screen.queryByRole('heading', { name: 'PQC policy profile' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'PQC profile' }));
    expect(await screen.findByRole('heading', { name: 'PQC policy profile' })).toBeInTheDocument();
    expect(screen.queryByText('The CBOM rules could not be loaded.')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Libraries' }));
    expect(await screen.findByRole('heading', { name: 'Crypto library catalog' })).toBeInTheDocument();
  });

  it('opens the section in the address and explains suppression limits to non-administrators', () => {
    renderWithProviders(<CbomPoliciesPage />, { initialEntries: ['/cbom-policies?tab=suppression'] });
    expect(screen.getByRole('tab', { name: 'Suppression & exceptions' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Only a tenant administrator can view and change suppression limits.')).toBeInTheDocument();
  });
});
