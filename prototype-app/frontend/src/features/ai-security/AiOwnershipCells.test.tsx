import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { AiOwnershipCells } from './AiOwnershipCells';
import { ownershipSourceLabel } from './ownershipEnvelope';
import type { AiOwnershipEnvelope } from './types';

function row(ownership: AiOwnershipEnvelope | null | undefined) {
  render(<table><tbody><tr><AiOwnershipCells ownership={ownership} /></tr></tbody></table>);
}

const base: AiOwnershipEnvelope = {};

describe('AI ownership cells', () => {
  it('ownerColumnRendersEnvelopeStates: owned shows the team, status and source', () => {
    row({ ...base, ownershipStatus: 'OWNED', ownerTeam: 'Payments', ownerSource: 'MANUAL', inheritanceDepth: 0 });
    expect(screen.getByText('Payments')).toBeInTheDocument();
    expect(screen.getByText('Owned')).toBeInTheDocument();
    expect(screen.getByText('Manual')).toBeInTheDocument();
  });

  it('shows unowned with the reason, never a team', () => {
    row({ ...base, ownershipStatus: 'UNOWNED', reason: 'not linked to an AI artifact' });
    expect(screen.getByText('No owner team')).toBeInTheDocument();
    expect(screen.getByText('not linked to an AI artifact')).toBeInTheDocument();
    expect(screen.getByText('Unowned')).toBeInTheDocument();
  });

  it('shows conflict and refreshing states', () => {
    row({ ...base, ownershipStatus: 'CONFLICT' });
    expect(screen.getByText('Ownership conflict')).toBeInTheDocument();
    expect(screen.getByText('Conflict')).toBeInTheDocument();
  });


  it('labels every canonical claim source kind by its product name', () => {
    expect(ownershipSourceLabel('SERVICENOW')).toBe('ServiceNow');
    expect(ownershipSourceLabel('AWS')).toBe('AWS');
    expect(ownershipSourceLabel('GCP')).toBe('GCP');
    expect(ownershipSourceLabel('AI_GRID')).toBe('AI Grid');
    expect(ownershipSourceLabel('ENTRA')).toBe('Entra');
    expect(ownershipSourceLabel('OKTA')).toBe('Okta');
  });

  it('says a missing envelope is unavailable and labels unknown sources readably', () => {
    row(undefined);
    expect(screen.getByText('Ownership unavailable')).toBeInTheDocument();
    expect(ownershipSourceLabel('SOME_NEW_KIND')).toBe('Some new kind');
    expect(ownershipSourceLabel(null)).toBe('—');
  });
});
