export type OwnershipAuthority =
  | 'NONE'
  | 'LEGACY'
  | 'SOURCE_DERIVED'
  | 'SOURCE_PROVIDED'
  | 'CMDB'
  | string;

export type OwnershipSummary = {
  displayName: string;
  ownerTeam?: string;
  ownerEmail?: string;
  managedBy?: string;
  department?: string;
  supportGroup?: string;
  assignedTo?: string;
  sourceSystem?: string;
  sourceType?: string;
  authority?: OwnershipAuthority;
  updatedAt?: string;
  /** The resolved owner (ownership MVP plan §7.5): team and status from the effective assignment. */
  ownershipStatus?: 'OWNED' | 'UNOWNED' | 'CONFLICT' | string;
  ownerTeamId?: string;
  assignmentId?: string;
  stale?: string;
  inheritanceDepth?: string;
};
