import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { OwnershipSummary } from '../../types/ownership';
import { OwnershipSummaryCard } from './OwnershipSummaryCard';

const base: OwnershipSummary = { displayName: 'Platform Ops' };

describe('OwnershipSummaryCard', () => {
  it('summaryCardShowsPendingMigrationDistinctFromUnowned', () => {
    const { unmount } = render(<OwnershipSummaryCard summary={{ ...base, authorityState: 'LEGACY_PENDING_MIGRATION' }} />);
    expect(screen.getByText('Pending migration')).toBeInTheDocument();
    expect(screen.queryByText('Unowned')).not.toBeInTheDocument();
    expect(screen.getByText('Platform Ops')).toBeInTheDocument();
    unmount();
    render(<OwnershipSummaryCard summary={{ displayName: '', authorityState: 'CANONICAL', ownershipStatus: 'UNOWNED' }} />);
    expect(screen.getByText('Unowned')).toBeInTheDocument();
    expect(screen.queryByText('Pending migration')).not.toBeInTheDocument();
  });

  it('shows the canonical owner team and status', () => {
    render(<OwnershipSummaryCard summary={{ ...base, authorityState: 'CANONICAL', ownershipStatus: 'OWNED', ownerTeam: 'Payments', sourceSystem: 'Manual' }} />);
    expect(screen.getByText('Owned')).toBeInTheDocument();
    expect(screen.getByText('Payments')).toBeInTheDocument();
    expect(screen.getByText('Manual')).toBeInTheDocument();
  });

  it('shows a conflict distinctly', () => {
    render(<OwnershipSummaryCard summary={{ ...base, authorityState: 'CANONICAL', ownershipStatus: 'CONFLICT' }} />);
    expect(screen.getByText('Conflict')).toBeInTheDocument();
  });

  it('hides the pending-migration wording when the caller opts out', () => {
    render(<OwnershipSummaryCard showPendingMigration={false} summary={{ ...base, authorityState: 'LEGACY_PENDING_MIGRATION' }} />);
    expect(screen.queryByText('Pending migration')).not.toBeInTheDocument();
    expect(screen.queryByText(/legacy model/)).not.toBeInTheDocument();
  });

  it('flags a stale result', () => {
    render(<OwnershipSummaryCard summary={{ ...base, authorityState: 'CANONICAL', ownershipStatus: 'OWNED', ownerTeam: 'Payments', stale: 'true' }} />);
    expect(screen.getByText(/may be out of date/)).toBeInTheDocument();
  });
});
