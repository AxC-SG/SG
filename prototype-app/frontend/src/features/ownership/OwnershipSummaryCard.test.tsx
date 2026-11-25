import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { OwnershipSummary } from '../../types/ownership';
import { OwnershipSummaryCard } from './OwnershipSummaryCard';

const base: OwnershipSummary = { displayName: 'Platform Ops' };

describe('OwnershipSummaryCard', () => {
  it('shows an unowned record with no owner team and never a free-text label', () => {
    render(<OwnershipSummaryCard summary={{ ...base, ownershipStatus: 'UNOWNED' }} />);
    expect(screen.getByText('Unowned')).toBeInTheDocument();
    expect(screen.getByText('No owner team')).toBeInTheDocument();
    expect(screen.queryByText('Platform Ops')).not.toBeInTheDocument();
  });

  it('shows the canonical owner team and status', () => {
    render(<OwnershipSummaryCard summary={{ ...base, ownershipStatus: 'OWNED', ownerTeam: 'Payments', sourceSystem: 'Manual' }} />);
    expect(screen.getByText('Owned')).toBeInTheDocument();
    expect(screen.getByText('Payments')).toBeInTheDocument();
    expect(screen.getByText('Manual')).toBeInTheDocument();
  });

  it('shows a conflict distinctly', () => {
    render(<OwnershipSummaryCard summary={{ ...base, ownershipStatus: 'CONFLICT' }} />);
    expect(screen.getByText('Conflict')).toBeInTheDocument();
  });


  it('flags a stale result', () => {
    render(<OwnershipSummaryCard summary={{ ...base, ownershipStatus: 'OWNED', ownerTeam: 'Payments', stale: 'true' }} />);
    expect(screen.getByText(/may be out of date/)).toBeInTheDocument();
  });
});
