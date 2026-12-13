import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ActorContextState } from '../auth/context';
import type { ActorContext } from '../auth/types';
import { renderWithProviders } from '../../test/test-utils';
import { AiSoftwareBadge } from './AiSoftwareBadge';

const actor = (aiSecurity: boolean): ActorContext => ({
  creator: false, principal: 'a', userId: 'u-1', tenantId: 't-1', tenantName: 'Acme', roles: ['ROLE_SECURITY_ANALYST'],
  entitlements: { 'ai.security': aiSecurity },
});

function renderBadge(props: { aiSoftwareClass?: string | null; toolKey?: string | null }, entitled: boolean) {
  return renderWithProviders(
    <ActorContextState.Provider value={actor(entitled)}>
      <AiSoftwareBadge {...props} />
    </ActorContextState.Provider>
  );
}

describe('AiSoftwareBadge', () => {
  it('links a catalogued host application to its AI Inventory entry', () => {
    renderBadge({ aiSoftwareClass: 'CODING_AGENT', toolKey: 'cursor' }, true);
    const link = screen.getByRole('link', { name: 'AI' });
    expect(link).toHaveAttribute('href', '/inventory/ai/endpoint-tools?tool=cursor');
    expect(link).toHaveAttribute('title', expect.stringContaining('Coding agent or AI desktop app'));
  });

  it('is a plain label without the AI Security entitlement or for packages', () => {
    renderBadge({ aiSoftwareClass: 'CODING_AGENT', toolKey: 'cursor' }, false);
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    expect(screen.getByText('AI')).toHaveAttribute('title', 'AI software: Coding agent or AI desktop app');
  });

  it('renders nothing for software that is not AI software', () => {
    const { container } = renderBadge({ aiSoftwareClass: null, toolKey: null }, true);
    expect(container).toBeEmptyDOMElement();
  });
});
