import type { OwnershipSummary } from '../../types/ownership';

export type ExceptionType = 'DEFERRED' | 'FALSE_POSITIVE' | 'ACCEPTED_RISK';
/** ACTIVE: applied and in force; EXPIRED: applied and past its expiry; REQUESTED: a request is pending. */
export type ExceptionState = 'ACTIVE' | 'EXPIRED' | 'REQUESTED';

/** The server's default "expiring soon" window. */
export const DEFAULT_EXPIRING_SOON_DAYS = 14;

export type AiSoftwareClass = 'AI_GATEWAY' | 'MODEL_SERVING' | 'AI_FRAMEWORK' | 'VECTOR_DATABASE' | 'MCP' | 'CODING_AGENT';

/** Workflow sub-state of an open malicious finding whose package is gone but whose credentials are not yet confirmed rotated. */
export const REMOVED_PENDING_ROTATION = 'REMOVED_PENDING_ROTATION';

export type FindingExposure = { componentId: string; version: string | null; purl: string | null; vulnerabilityId: string; externalId: string; severity: string; state: 'AFFECTED' | 'CLEARED' | 'UNKNOWN'; lastEvaluatedAt: string | null };
export type Finding = {
  scope?: 'APPLICATION_COMPONENT' | 'EXPOSURE';
  exposures?: FindingExposure[];
  id: string;
  displayId: string;
  componentId: string;
  assetName: string;
  assetIdentifier: string;
  assetType: string;
  packageName: string;
  packageVersion: string;
  vulnerabilityId: string;
  /** VULNERABILITY (or absent), AI_POSTURE, AI_EXPOSURE, or CRYPTO for a mirrored CBOM finding. */
  findingKind?: string;
  workflowSubstate?: string;
  targetState?: string;
  verificationRequired?: boolean;
  verificationStatus?: 'NOT_REQUIRED' | 'REQUESTED' | 'ACCEPTED' | 'REJECTED';
  verificationEvidence?: string;
  verificationRequestedAt?: string;
  verificationCompletedAt?: string;
  verificationActor?: string;
  source: string;
  creationSource: 'MANUAL' | 'AUTOMATIC';
  severity: string;
  inKev: boolean;
  epss?: number;
  riskScore: number;
  confidenceScore: number;
  matchedBy: string;
  /** Display name of the assignee principal ({@link assigneePrincipalId}), a workspace member. */
  assigneeName?: string;
  dueAt?: string;
  suppressionReason?: string;
  suppressedUntil?: string;
  suppressedByRuleId?: string;
  suppressedByRuleName?: string;
  /** Why a SUPPRESSED finding is suppressed; absent on rows written before the type existed. */
  exceptionType?: ExceptionType;
  evidence: string;
  precedenceTrace?: string;
  vexStatus?: string;
  vexProvider?: string;
  vexFreshness?: string;
  matchedVexAssertionId?: string;
  impactReason?: string;
  firstObservedAt: string;
  lastObservedAt: string;
  decisionState: 'AFFECTED' | 'NOT_AFFECTED' | 'FIXED' | 'UNDER_INVESTIGATION' | 'NEEDS_REVIEW';
  status: 'OPEN' | 'RESOLVED' | 'SUPPRESSED' | 'AUTO_CLOSED';
  updatedAt: string;
  eolSlug?: string;
  eolCycle?: string;
  eolDate?: string;
  isEol?: boolean;
  eolDaysRemaining?: number;
  incidentId?: string;
  incidentStatus?: string;
  /** The Findings Score rules that set `riskScore`, strongest first (stored with it on the server). */
  riskReasons?: RiskReason[];
  /** When Risk last changed; absent until first scored. */
  riskScoredAt?: string | null;
  consecutiveMisses?: number;
  autoCloseEligibleAt?: string;
  closedAt?: string;
  closedBy?: string;
  closedReason?: 'MANUAL_FIXED' | 'MANUAL_FALSE_POSITIVE' | 'MANUAL_ACCEPTED_RISK' |
    'AUTO_NOT_OBSERVED' | 'AUTO_COMPONENT_REMOVED' | 'AUTO_ASSET_RETIRED' |
    'AUTO_DUPLICATE' | 'AUTO_SOURCE_DISABLED' | 'AUTO_POLICY_PLATFORM_DEPRECATED' |
    'AUTO_POLICY_TENANT_DISABLED' | 'AUTO_SUPPRESSED_BY_RULE';
  closedRuleId?: string;
  ownership?: OwnershipSummary;
  /** The assigned application principal (an active workspace member). */
  assigneePrincipalId?: string | null;
  /** Declared AI-BOM resources this VULNERABILITY finding transitively affects, if any. */
  affectedAiResources?: Array<{ id: string; name: string; resourceKind: string }>;
  /** A malicious package (OSV MAL- ID): remove it and rotate credentials, do not upgrade. */
  malicious?: boolean;
  /** Curated AI software class of the component (for example AI_GATEWAY), or null when it is not AI software. */
  aiSoftwareClass?: AiSoftwareClass | null;
};
export type FindingPage = {
  items: Finding[];
  page: number;
  size: number;
  totalItems: number;
  totalPages: number;
  nextCursor?: string | null;
};

export type FindingsFilterModel = {
  groupField?: string;
  groupValue?: string;
  page?: number;
  size?: number;
  cursor?: string;
  limit?: number;
  queueKey?: string;
  severity?: string[];
  status?: string[];
  decisionState?: string[];
  creationSource?: Array<'MANUAL' | 'AUTOMATIC'>;
  matchMethod?: string[];
  vexStatus?: string[];
  vexFreshness?: string[];
  vexProvider?: string[];
  minConfidence?: number;
  vulnerabilityId?: string;
  packageName?: string;
  ecosystem?: string;
  /** The assignee principal (a workspace member); exact match. */
  assigneePrincipalId?: string;
  unassignedOnly?: boolean;
  incidentLinked?: boolean;
  dueDateBand?: 'overdue' | 'due-soon' | 'on-track' | 'no-sla';
  assetName?: string;
  patchAvailable?: boolean;
  suppressedUntilBand?: 'expiring-soon' | 'expired';
  assetType?: string[];
  /**
   * Finding kinds to include. Omitted or empty means every kind, which keeps All Findings
   * inclusive; the AI Findings "Software Vulnerabilities" tab selects VULNERABILITY explicitly.
   */
  findingKind?: string[];
  /** Restricts to findings transitively affecting one of these declared AI-BOM resource ids. */
  affectedAiResourceId?: string[];
  /** true = affects any declared AI resource; false = affects none. Independent of the id filter. */
  hasAffectedAiResource?: boolean;
  /** true = malicious-package findings only; false = excludes them. */
  malicious?: boolean;
  /** true = VULNERABILITY findings on AI software (declared AI-BOM resource or curated catalogue); needs cursor paging (limit). */
  aiSoftware?: boolean;
  /** Canonical owner team (stable ID) and resolved status; server-side, cursor paging only (ownership plan §9.7). */
  ownerTeamId?: string;
  ownershipStatus?: 'OWNED' | 'UNOWNED' | 'CONFLICT';
  /** Exception filters; exception state, never ownership. */
  exceptionType?: ExceptionType[];
  exceptionState?: ExceptionState[];
  suppressionRuleId?: string;
  /** Suppressions expiring within `expiringSoonDays` (the server defaults to 14). */
  expiringSoon?: boolean;
  expiringSoonDays?: number;
};

export type FindingQueueKind = 'BUILT_IN' | 'PERSONAL';

export type FindingQueueSummary = FindingSummary;

export type FindingQueueDefinition = {
  id?: string | null;
  key: string;
  title: string;
  description?: string | null;
  kind: FindingQueueKind;
  ownerType: 'SYSTEM' | 'USER' | 'TEAM';
  editable: boolean;
  isDefault: boolean;
  matchingCount: number;
  filter: FindingsFilterModel;
  summary: FindingQueueSummary;
};

export type ActiveFindingsQueryContext = {
  queueKey: string;
  title: string;
  queueKind: FindingQueueKind;
  editable: boolean;
  baseFilter: FindingsFilterModel;
  adHocFilters: FindingsFilterModel;
  healthScopeLabel: string;
};

export type FindingQueueUpsertRequest = {
  title: string;
  description?: string;
  filter: FindingsFilterModel;
  displayOrder?: number;
  sourceQueueKey?: string;
  setAsDefault?: boolean;
};

export type FindingCountBucket = {
  key: string;
  count: number;
};

export type FindingAssetCount = {
  assetName: string;
  count: number;
};

export type FindingSummary = {
  openCount: number;
  criticalOpenCount: number;
  withIncidentCount: number;
  unassignedOpenCount: number;
  overdueOpenCount: number;
  noSlaOpenCount: number;
};

export type FindingDistributions = {
  severityCounts: FindingCountBucket[];
  statusCounts: FindingCountBucket[];
  topAssets: FindingAssetCount[];
};

export type FindingBacklogHealth = {
  overdue: number;
  dueSoon: number;
  onTrack: number;
  noSla: number;
};

export type FindingProjectionStatus = {
  lastComputedAt?: string;
  findingCount: number;
  sourceFindingCount: number;
  stale: boolean;
  driftCount: number;
  lastRebuildDurationMs?: number | null;
};

export type FindingFilterValues = {
  severities: string[];
  statuses: string[];
  decisionStates: string[];
  matchMethods: string[];
  vexStatuses: string[];
  vexFreshness: string[];
  vexProviders: string[];
};

export type FindingBulkWorkflowRequest = {
  findingIds?: string[];
  applyToFiltered?: boolean;
  severity?: string[];
  status?: string[];
  decisionState?: string[];
  matchMethod?: string[];
  vexStatus?: string[];
  vexFreshness?: string[];
  vexProvider?: string[];
  minConfidence?: number;
  vulnerabilityId?: string;
  packageName?: string;
  ecosystem?: string;
  workflowStatus?: 'OPEN' | 'RESOLVED' | 'SUPPRESSED' | 'AUTO_CLOSED';
  /** An active workspace member; validated once for the request. Never changes ownership. */
  assigneePrincipalId?: string;
  dueAt?: string;
  suppressionReason?: string;
  suppressedUntil?: string;
  exceptionType?: ExceptionType;
  compensatingControl?: string;
  actor?: string;
};

export type FindingBulkWorkflowResponse = {
  targeted: number;
  updated: number;
  failed: number;
  message: string;
};

export type FindingSuppressionRequestCreate = {
  reason: string;
  /** Required only for an accepted risk; the server rejects an accepted risk without one. */
  compensatingControl?: string | null;
  /** Null only where the policy allows no expiry (a false positive). */
  proposedSuppressedUntil: string | null;
  /** Absent reads as DEFERRED on the server. */
  exceptionType?: ExceptionType;
};

export type FindingSuppressionRequest = FindingSuppressionRequestCreate & {
  id: string;
  findingId: string;
  findingKind: string;
  severityAtRequest: string;
  requestedBy: string;
  requestedAt: string;
  decisionDueAt: string;
  /** The server writes REQUESTED for a pending request; PENDING is accepted for older fixtures. */
  status: 'REQUESTED' | 'PENDING' | 'APPROVED' | 'REJECTED' | 'CANCELLED' | 'EXPIRED';
  decidedBy?: string | null;
  decidedAt?: string | null;
  decisionReason?: string | null;
  appliedEventId?: string | null;
  exceptionType?: ExceptionType;
};

export type FindingSuppressionDecision = {
  decision: 'APPROVE' | 'REJECT';
  reason?: string;
};
export type FindingVerificationRequest = {
  action: 'REQUEST' | 'ACCEPT' | 'REJECT';
  targetState?: string;
  evidence?: string;
  assessmentRunId?: string;
};
export type FindingVerificationResponse = {
  findingId: string;
  workflowSubstate?: string;
  targetState?: string;
  verificationRequired: boolean;
  verificationStatus: 'NOT_REQUIRED' | 'REQUESTED' | 'ACCEPTED' | 'REJECTED';
  verificationEvidence?: string;
  verificationRequestedAt?: string;
  verificationCompletedAt?: string;
  verificationActor?: string;
};
export type FindingComment = {
  id: string;
  author: string;
  body: string;
  createdAt: string;
};

export type FindingEvent = {
  id: string;
  eventType: string;
  actor: string;
  summary: string;
  detailsJson?: string;
  createdAt: string;
};

export type FindingTimeline = {
  findingId: string;
  events: FindingEvent[];
  comments: FindingComment[];
};

export type VulnerabilityDetail = {
  externalId: string;
  source: string;
  title: string;
  description: string;
  severity: string;
  cvssScore?: number;
  cvssVersion?: string;
  cvssVector?: string;
  attackVector?: string;
  attackComplexity?: string;
  privilegesRequired?: string;
  userInteraction?: string;
  scope?: string;
  exploitabilityScore?: number;
  impactScore?: number;
  cweIds?: string;
  references: string[];
  sourceIdentifier?: string;
  vulnStatus?: string;
  publishedAt?: string;
  lastModifiedAt?: string;
  inKev: boolean;
  relatedOpenFindings: number;
};

export type ExceptionTeamRef = { id: string; name?: string | null };

/** `GET /findings/{id}/exception`: the exception panel's read model; the only response that carries the compensating control. */
export type FindingExceptionSummary = {
  findingId: string;
  findingKind?: string | null;
  findingStatus: Finding['status'];
  exceptionType?: ExceptionType | null;
  exceptionState: 'ACTIVE' | 'EXPIRED' | 'REQUESTED' | 'NONE';
  reason?: string | null;
  compensatingControl?: string | null;
  suppressedUntil?: string | null;
  suppressionRuleId?: string | null;
  suppressionRuleName?: string | null;
  /** The finding's live owner team and ownership status; null while its domain is not canonical. */
  currentOwnerTeam?: ExceptionTeamRef | null;
  currentOwnershipStatus?: string | null;
  requestStatus?: string | null;
  requestedBy?: string | null;
  requestedAt?: string | null;
  ownerTeamAtRequest?: ExceptionTeamRef | null;
  decidedBy?: string | null;
  decidedAt?: string | null;
  ownerTeamAtDecision?: ExceptionTeamRef | null;
};

/** One Findings Score rule that matched a finding (`FindingRisk.Reason` on the server). */
export type RiskReason = {
  /** The rule option, `TABLE.column` (for example `VULNERABILITY.isInKev`). */
  option: string;
  operator: string;
  /** The rule's value. */
  value: string;
  /** The finding's value for the option. */
  actual: unknown;
  points: number;
  /** The floor the rule sets, or null. */
  floor: number | null;
};

/** Whether a finding's owner team was emailed (malicious-package owner email, `GET /findings/{id}/owner-notifications`). */
export type FindingOwnerNotification = {
  kind: 'MALICIOUS_PACKAGE';
  status: 'PENDING' | 'PROCESSING' | 'SENT' | 'NOT_SENT' | 'FAILED' | 'UNKNOWN';
  outcomeReason: 'FINDING_CLOSED' | 'OWNER_UNOWNED' | 'OWNER_CONFLICT' | 'EMAIL_NOT_CONFIGURED' | 'TENANT_KEY_NOT_READY'
    | 'TEAM_HAS_NO_ADDRESS' | 'PROVIDER_REJECTED' | 'PROVIDER_NO_ANSWER' | null;
  ownerTeamId: string | null;
  ownerTeamName: string | null;
  attemptCount: number;
  createdAt: string;
  completedAt: string | null;
};
