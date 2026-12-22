import { fireEvent, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api/client';
import { renderWithProviders } from '../test/test-utils';
import { CbomPoliciesPage } from './CbomPoliciesPage';

describe('CbomPoliciesPage', () => {
  afterEach(() => vi.restoreAllMocks());

  it('splits CBOM and PQC policies into three sections', async () => {
    const rules = vi.spyOn(api, 'getCbomRuleConfiguration').mockRejectedValue(new Error('down'));
    vi.spyOn(api, 'getCbomPolicyProfile').mockRejectedValue(new Error('down'));
    vi.spyOn(api, 'getCryptoLibraryOverrides').mockRejectedValue(new Error('down'));
    renderWithProviders(<CbomPoliciesPage />);

    expect(screen.queryByRole('heading', { name: 'Cryptographic Governance' })).not.toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: 'CBOM rule package' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'CI gate policies' })).not.toBeInTheDocument();
    expect(rules).toHaveBeenCalled();
    expect(await screen.findByRole('heading', { name: 'PQC policy profile' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Crypto library catalog' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Libraries' }));
    expect(await screen.findByRole('heading', { name: 'Crypto library catalog' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'PQC policy profile' })).not.toBeInTheDocument();

    expect(screen.queryByRole('button', { name: 'CI gate policies' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Suppression & exceptions' }));
    expect(screen.queryByRole('heading', { name: 'CBOM rule package' })).not.toBeInTheDocument();
  });
});
