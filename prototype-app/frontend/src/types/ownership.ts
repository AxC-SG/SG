/**
 * The ownership envelope on assets, findings and AI rows: the effective assignment (ownership MVP plan §7.5). The
 * owner is always the resolved team; {@code supportGroup} is observed CMDB evidence only and never decides the owner.
 */
export type OwnershipSummary = {
  /** The owner team's name, "Unowned" or "Ownership conflict". */
  displayName: string;
  ownerTeam?: string;
  ownershipStatus?: 'OWNED' | 'UNOWNED' | 'CONFLICT' | string;
  ownerTeamId?: string;
  subjectId?: string;
  originSubjectId?: string;
  assignmentId?: string;
  /** The source kind of the winning claim, for example MANUAL or SERVICENOW. */
  sourceSystem?: string;
  /** When the effective assignment was resolved. */
  updatedAt?: string;
  stale?: string;
  inheritanceDepth?: string;
  /** The asset's observed support group, sent with supportGroupRole EVIDENCE. */
  supportGroup?: string;
  supportGroupRole?: 'EVIDENCE' | string;
};
