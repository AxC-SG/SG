/**
 * Resolved-ownership envelope returned beside raw inventory evidence (ownership MVP plan §7.5, §9.3, §9.4).
 * Mirrors the backend `OwnershipReadAdapter.Summary`.
 */
export type ResolvedOwnership = {
  objectId: string;
  subjectId?: string | null;
  ownerTeamId?: string | null;
  ownerTeamName?: string | null;
  /** OWNED, UNOWNED or CONFLICT; null while a linked row's cached result is still being computed. */
  ownershipStatus?: 'OWNED' | 'UNOWNED' | 'CONFLICT' | string | null;
  originSubjectId?: string | null;
  assignmentId?: string | null;
  sourceKind?: string | null;
  resolvedAt?: string | null;
  stale?: boolean | null;
  inheritanceDepth?: number | null;
};

export function hasResolvedOwnership(ownership: ResolvedOwnership | null | undefined): ownership is ResolvedOwnership {
  return ownership != null;
}

/** Display label for a canonical envelope; never a raw CMDB/cloud value. */
export function resolvedOwnerLabel(ownership: ResolvedOwnership): string {
  switch (ownership.ownershipStatus) {
    case 'OWNED':
      return ownership.ownerTeamName ?? 'Unknown team';
    case 'CONFLICT':
      return 'Ownership conflict';
    case 'UNOWNED':
      return 'Unowned';
    default:
      return 'Refreshing ownership';
  }
}

/** True when a canonical envelope has no single accountable team (Unowned, Conflict or not yet computed). */
export function lacksResolvedOwner(ownership: ResolvedOwnership): boolean {
  return ownership.ownershipStatus !== 'OWNED';
}

/** Ownership status cell; no envelope or no status yet reads Refreshing. */
export function findingOwnershipStatus(ownership: { ownershipStatus?: string | null } | null | undefined): {
  label: string;
  className: string;
} {
  switch (ownership?.ownershipStatus) {
    case 'OWNED':
      return { label: 'Owned', className: 'status-pill status-success' };
    case 'CONFLICT':
      return { label: 'Conflict', className: 'status-pill status-open' };
    case 'UNOWNED':
      return { label: 'Unowned', className: 'status-pill status-suppressed' };
    default:
      return { label: 'Refreshing', className: 'status-pill status-investigating' };
  }
}

export function ownershipAssignmentKind(ownership: ResolvedOwnership): string | undefined {
  if (ownership.inheritanceDepth == null || ownership.ownershipStatus !== 'OWNED') return undefined;
  return ownership.inheritanceDepth === 0 ? 'Direct' : `Inherited (${ownership.inheritanceDepth} level${ownership.inheritanceDepth === 1 ? '' : 's'} up)`;
}
