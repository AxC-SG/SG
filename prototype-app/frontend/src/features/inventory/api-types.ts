import type { ResolvedOwnership } from '../ownership/resolvedOwnership';

export type Asset = {
  id: string;
  type: string;
  name: string;
  identifier: string;
  serviceName?: string;
  environment?: string;
  ownerTeam?: string;
  ownerEmail?: string;
  businessCriticality: string;
  state: string;
  lastInventoryAt?: string;
  lastCmdbSyncAt?: string;
  /** Resolved ownership; absent/null until inventory ownership is canonical. `ownerTeam`/`ownerEmail` stay raw evidence. */
  ownership?: ResolvedOwnership | null;
};

export type HostAssetSummary = {
  assetId: string;
  ciId: string;
  name: string;
  identifier: string;
  sysId: string;
  environment?: string;
  ownerEmail?: string;
  managedBy?: string;
  department?: string;
  supportGroup?: string;
  assignedTo?: string;
  businessCriticality?: string;
  state?: string;
  lastInventoryAt?: string;
  lastCmdbSyncAt?: string;
  ssmManaged?: boolean;
  ssmPingStatus?: string;
  ssmLastPingAt?: string;
  ssmInventoryAvailable?: boolean;
  ssmInventoryLastCapturedAt?: string;
  missingIamInstanceProfile?: boolean;
  aliasCount: number;
  installedSoftwareCount: number;
  openFindingCount: number;
  totalFindingCount: number;
  unresolvedReviewCount: number;
  /** Disjoint with the open count: suppressed findings that are neither a false positive nor an accepted risk. */
  suppressedFindingCount?: number;
  falsePositiveFindingCount?: number;
  acceptedRiskFindingCount?: number;
};

export type HostAliasRecord = {
  id: string;
  aliasName: string;
  sourceSystem: string;
  confidence?: number;
  firstSeenAt?: string;
  lastSeenAt?: string;
};

export type HostSoftwareInstanceRecord = {
  id: string;
  inventoryComponentId?: string;
  displayName: string;
  publisher?: string;
  version?: string;
  normalizedPublisher?: string;
  normalizedProduct?: string;
  normalizedVersion?: string;
  sourceSystem: string;
  versionEvidence?: string;
  activeInstall: boolean;
  unlicensedInstall: boolean;
  installDate?: string;
  lastScanned?: string;
  lastUsed?: string;
  discoveryModelPrimaryKey?: string;
  softwareIdentity?: string;
  cpe23?: string;
  needsVersionReview: boolean;
  needsIdentityReview: boolean;
  needsDiscoveryModelReview: boolean;
  eolSlug?: string;
  eolCycle?: string;
  eolDate?: string;
  isEol?: boolean;
  eolDaysRemaining?: number;
};

export type HostFindingRecord = {
  id: string;
  displayId?: string;
  vulnerabilityId?: string;
  packageName?: string;
  packageVersion?: string;
  severity?: string;
  status?: string;
  decisionState?: string;
  riskScore?: number;
  confidenceScore?: number;
  matchedBy?: string;
  /** Display name of the finding's assignee, a workspace member. */
  assigneeName?: string;
  creationSource?: 'MANUAL' | 'AUTOMATIC';
  dueAt?: string;
  firstObservedAt?: string;
  lastObservedAt?: string;
  exceptionType?: 'DEFERRED' | 'FALSE_POSITIVE' | 'ACCEPTED_RISK' | null;
};

export type HostApplicableCveRecord = {
  stateId: string;
  vulnerabilityId: string;
  externalId?: string;
  severity?: string;
  cvssScore?: number;
  epssScore?: number;
  packageName?: string;
  version?: string;
  impactState?: string;
  lastEvaluatedAt?: string;
};

export type BomEvidenceDocument = {
  bomId: string;
  assetId?: string;
  bomType?: string;
  specFamily?: string;
  documentFormat?: string;
  sourceType?: string;
  sourceSystem?: string;
  sourceReference?: string;
  sourceLabel?: string;
  documentName?: string;
  checksumSha256?: string;
  componentCount: number;
  evidenceCount: number;
  vulnerabilityLinkCount: number;
  ingestedAt?: string;
};

export type BomEvidenceComponent = {
  componentId: string;
  bomId: string;
  name: string;
  version?: string;
  supplier?: string;
  purl?: string;
  cpe?: string;
  license?: string;
  workflowStatus?: string;
  evidenceCount: number;
  vulnerabilityCount: number;
  sourceSystem?: string;
  sourceReference?: string;
};

export type BomEvidenceSummary = {
  documentCount: number;
  componentCount: number;
  evidenceCount: number;
  vulnerabilityLinkCount: number;
  componentsInWorkflow: number;
  documents: BomEvidenceDocument[];
  components: BomEvidenceComponent[];
};

export type HostAssetDetail = {
  host: HostAssetSummary;
  bomEvidence: BomEvidenceSummary;
  aliases: HostAliasRecord[];
  software: HostSoftwareInstanceRecord[];
  findings: HostFindingRecord[];
  applicableCves: HostApplicableCveRecord[];
  ownership?: ResolvedOwnership | null;
};

export type InventoryComponentRecord = {
  id: string;
  assetId: string;
  assetName: string;
  assetIdentifier: string;
  assetType: 'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE';
  componentStatus: 'ACTIVE' | 'RETIRED';
  ecosystem: string;
  packageName: string;
  packageGroup?: string;
  license?: string;
  scope?: string;
  version?: string;
  normalizedName?: string;
  normalizedVersion?: string;
  purl: string;
  componentDigest?: string;
  softwareIdentity?: string;
  cveCount: number;
  impactedCveCount: number;
  cveIds: string[];
  sourceSystem?: string;
  sourceType?: string;
  sourceReference?: string;
  uploadedAt?: string;
  lastObservedAt: string;
  retiredAt?: string;
  needsReview: boolean;
  reviewItemCount: number;
  reviewMissingVersion: boolean;
  reviewUnmappedSoftware: boolean;
  reviewLowConfidenceAlias: boolean;
  reviewDiscoveryModel: boolean;
  eolSlug?: string;
  eolCycle?: string;
  eolDate?: string;
  isEol?: boolean;
  eolDaysRemaining?: number;
  /** Resolved owner of the component's occurrence (Phase 0B §3.7); absent until CLOUD_BOM inventory reads are canonical. */
  ownership?: ResolvedOwnership | null;
  /** AI software class when the component is AI software; its home is AI Inventory. */
  aiSoftwareClass?: string | null;
  /** Its "AI tools on endpoints" entry in AI Inventory, for catalogued host applications. */
  aiEndpointToolKey?: string | null;
};

export type InventoryComponentPage = {
  items: InventoryComponentRecord[];
  page: number;
  size: number;
  totalItems: number;
  totalPages: number;
};

export type InventoryComponentFilterValues = {
  assetTypes: string[];
  componentStatuses: string[];
  sourceSystems: string[];
  ecosystems: string[];
};
