import type { AutomationPolicy, AutomationPolicyRecord, AutomationRun, AutomationItem, AutomationPreview, AutomationScopeOptions } from '../features/configurations/automation/types';
import * as Sentry from '@sentry/react';
import { telemetryPath } from '../lib/telemetryPrivacy';
import type {
  RiskPolicy,
  SuppressionRule,
  SuppressionRuleRequest,
} from '../features/configurations/types';
import type {
  Finding,
  FindingBulkWorkflowRequest,
  FindingBulkWorkflowResponse,
  FindingBacklogHealth,
  FindingDistributions,
  FindingFilterValues,
  FindingProjectionStatus,
  FindingExceptionSummary,
  FindingSuppressionDecision,
  FindingSuppressionRequest,
  FindingSuppressionRequestCreate,
  FindingVerificationRequest,
  FindingVerificationResponse,
  FindingQueueDefinition,
  FindingQueueUpsertRequest,
  FindingPage,
  FindingsFilterModel,
  FindingOwnerNotification,
  FindingSummary
} from '../features/findings/types';
import type {
  ApplicableSoftwarePage,
  Dashboard,
  DashboardCveInventoryMap,
  GridExposure,
  ImpactedCvePage
} from '../features/dashboard/types';
import type { CreateServiceNowIncidentRequest, ServiceNowIncidentResponse } from '../features/cve-workbench/types';
import type {
  DirectoryGroup,
  DirectoryImportKind,
  DirectoryImportReport,
  DirectoryMembership,
  DirectoryPerson,
  DirectoryPersonCreate,
  DirectoryPersonUpdate,
  ExternalGroupRow,
  GroupMappingChange,
  GroupMappingImpact,
  GroupTeamMapping,
  AwsOrganizationsRole,
  AwsOrganizationsRoleTest,
  CloudOwnershipSettingsRequest,
  CloudOwnershipSource,
  IdentitySource,
  IdentitySourceConnectionTest,
  IdentitySourcePreview,
  IdentitySourceRequest,
  IdentitySourceSyncRequest,
  OwnershipCoverage,
  OwnershipCoverageConsumer,
  OwnershipExceptionsByTeam,
  OwnershipEncryptionStatus,
  OwnershipReviewItem,
  OwnershipTeam,
  OwnershipTeamAlias,
  OwnershipTeamRequest
} from '../features/ownership/types';
import type { ResolvedOwnership } from '../features/ownership/resolvedOwnership';
import type {
  ClusterImpactResult,
  ConnectorIssueGroup,
  CorrelationOverridePayload,
  EcosystemMatchRateReport,
  NormalizationOverridePayload,
  OperationalDashboard,
  PerformanceScorecard,
  OperationalQualityFilterValues,
  OperationalQualityIssueDetail,
  OperationalQualityIssuePage,
  OperationalQualitySummary,
  OperationalSectionResponse,
  SloStatus,
  TenantAttentionRow,
  SoftwareIdentitySearchResult
} from '../features/operations/types';
import type {
  AwsConnectionTestResponse,
  AwsDiscoveryConfig,
  AwsDiscoveryConfigRequest,
  AwsDiscoveryTarget,
  AwsDiscoveryTargetRequest,
  AzureConnectionTestResponse,
  AzureDiscoveryConfig,
  AzureDiscoveryConfigRequest,
  AzureDiscoveryTarget,
  AzureDiscoveryTargetRequest,
  CmdbAssetRecord,
  CmdbAssetSyncResponse,
  GithubSbomSource,
  IngestionEvidence,
  IngestionResult,
  SccmCmdbConfig,
  SccmCmdbConfigRequest,
  SccmConnectionTestResponse,
  ServiceNowCmdbConfig,
  ServiceNowCmdbConfigRequest,
  ServiceNowCmdbConnectionTest,
  CloudResourceFilters,
  CloudResourcePage,
  GcpConnectionTestResponse,
  GcpDiscoveryConfig,
  GcpDiscoveryConfigRequest,
  GcpDiscoveryTarget,
  GcpDiscoveryTargetRequest,
  CreateFindingTicketRequest,
  TicketPreview,
  TicketPreviewRequest,
  FindingTicketResponse,
  JiraConnectionTest,
  JiraTicketingConfig,
  JiraTicketingConfigRequest,
  TicketingProviderStatus,
  SyncRun,
  SyncTriggerResponse,
  VexAssertionRepairSummary,
  VulnerabilitySourceFilterConfig,
  VulnerabilitySourceFilterConfigRequest,
  VulnerabilitySourceSystem
} from '../features/connect/types';
import type {
  Asset,
  HostAssetDetail,
  InventoryComponentFilterValues,
  InventoryComponentPage
} from '../features/inventory/api-types';
import type { PlatformObservationPage, PlatformVulnIntelDetail, PlatformVulnSourceStats, VulnRepoDashboard } from '../features/vuln-repo-dashboard/types';
import type {
  CbomComponentDetail,
  CbomInventoryFilters,
  CbomInventoryPage,
  CbomOverview,
  CbomReport,
  CbomSemanticDiff,
  CbomTrends,
  CryptoEffectiveness,
  CbomBlastRadius,
  CbomContradiction,
  CbomGatePolicy,
  CbomPortfolio,
  CbomPqcProgress,
  CryptoRemediationQueue,
  FindingTicketAttempt,
} from '../features/cbom/types';
import type {
  AuditEvent,
  AllowedTenant,
  AuthContext,
  DemoInvite,
  DemoInviteValidationResponse,
  DemoSetupLink,
  DemoRequest,
  DemoRequestCreateRequest,
  DemoStatus,
  AuthTokenResponse,
  InventoryConnectorHealth,
  PlatformUser,
  PlatformUserRequest,
  PlatformUserSetupLink,
  PlatformOwnerTenantMembershipRequest,
  ServiceAccount,
  ServiceAccountRequest,
  Tenant,
  TenantBulkInviteResponse,
  TenantInvite,
  TenantInviteRequest,
  TenantInviteValidationResponse,
  TenantCreateRequest,
  TenantOwnerRecoveryRequest,
  TenantSchemaStatusPage,
  TenantMember,
  TenantMemberRequest,
  TenantMemberUpdateRequest,
  TenantSupportGrant,
  TenantSupportGrantRequest
} from '../features/admin/types';

export type BomType = 'SBOM' | 'AI_BOM' | 'CBOM' | 'VENDOR';

export type BomFetchPayload = {
  bomType: BomType;
  assetType: 'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE';
  assetName: string;
  assetIdentifier: string;
  sourceUrl: string;
  sourceLabel?: string;
  supplier?: string;
  authorizationHeader?: string;
  sourceId?: string;
};

export type BomUploadMetadata = Pick<BomFetchPayload, 'bomType' | 'assetType' | 'assetName' | 'assetIdentifier' | 'supplier'> & {
  sourceId?: string;
  completeness?: 'COMPLETE_ASSET_SOFTWARE';
};

type BomUploadStatus = {
  uploadId: string;
  status: string;
  expiresAt: string;
  jobId: string | null;
};

type BomUploadTicket = {
  upload: BomUploadStatus;
  uploadUrl: string | null;
  uploadHeaders: Record<string, string>;
};

export type BomIngestionResult = {
  bomId: string;
  assetId: string;
  bomType: string;
  format: string;
  formatVersion: string;
  specFamily: string;
  documentFormat: string;
  supportLevel: string;
  supported: boolean;
  warnings: string[];
  componentCount: number;
  findingsGenerated: number;
  status: string;
  action: string;
};

export type CbomPostureSummary = {
  id: string;
  assetId: string;
  assetName: string;
  lastSourceBomId: string | null;
  totalComponents: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  infoFindings: number;
  acceptedFindings: number;
  quantumVulnerable: number;
  weakAlgorithms: number;
  expiringCerts: number;
  postureScore: number | null;
  lastEvaluatedAt: string | null;
};

export type CbomComponent = {
  id: string;
  assetId: string;
  sourceBomId: string;
  bomRef: string | null;
  name: string;
  description: string | null;
  assetType: string;
  componentType: string | null;
  primitive: string | null;
  keySize: number | null;
  curve: string | null;
  padding: string | null;
  protocolVersion: string | null;
  state: string | null;
  format: string | null;
  storageLocation: string | null;
  transmission: string | null;
  sensitivity: string | null;
  usedIn: string | null;
  notAfter: string | null;
  riskScore: number | null;
  openFindingCount: number;
  highFindingCount: number;
  criticalFindingCount: number;
  /** Resolved owner of the component's occurrence (Phase 0B §3.7); absent until CLOUD_BOM inventory reads are canonical. */
  ownership?: ResolvedOwnership | null;
};

export type CbomRiskFinding = {
  id: string;
  componentId: string;
  componentName: string;
  assetId: string;
  ruleId: string;
  riskClass: string;
  severity: string;
  title: string;
  detail: string | null;
  evidence: string | null;
  recommendation: string | null;
  status: string;
  firstSeenAt: string;
  lastSeenAt: string;
};

export type CbomSuppressionSettings = {
  tenantId: string;
  requireDistinctSuppressionApprover: boolean;
  suppressionRequestDeadlineDays: number;
  lowSuppressionMaxDays: number;
  mediumSuppressionMaxDays: number;
  highSuppressionMaxDays: number;
  criticalSuppressionMaxDays: number;
  updatedBy: string;
  updatedAt: string;
  version: number;
};

export type CbomSuppressionSettingsUpdate = Omit<CbomSuppressionSettings, 'tenantId' | 'updatedBy' | 'updatedAt' | 'version'>;

export type CbomAssessment = {
  id: string; bomId: string; previousBomId: string | null; artifactChecksum: string; rulePackageId: string;
  rulePackageVersion: string; rulePackageDigest: string; evaluatorVersion: string;
  status: string; validationOutcome: string; componentCount: number; findingCount: number;
  confidenceScore: number | null; completenessScore: number | null;
  startedAt: string | null; completedAt: string | null;
  validationIssues: Array<{ id: string; code: string; severity: string; jsonPointer: string | null; message: string }>;
  claimAssurances: Array<{ id: string; componentId: string | null; claimPath: string; assuranceLevel: string; evidenceState: string; explanation: string }>;
};
export type CbomRuleConfiguration = {
  packageId: string; versionPolicy: 'FOLLOW_LATEST' | 'PINNED'; pinnedVersion: string | null;
  parameters: Record<string, number>; version: number; updatedBy: string;
  effectiveVersion: string | null;
  pinState: 'CURRENT' | 'UPGRADE_AVAILABLE' | 'DEPRECATED' | 'UPGRADE_REQUIRED' | 'UNSUPPORTED';
  remediation: string | null;
  availableVersions: Array<{
    version: string; title: string; digest: string; evaluatorMajor: number; rolloutStage: string;
    deprecatedAt: string | null; retiresAt: string | null; pinnable: boolean; tenantStatus: string | null;
  }>;
  history: Array<{
    id: string; action: string; fromVersion: string | null; toVersion: string | null; versionPolicy: string;
    actor: string; reason: string; impactJson: string | null; createdAt: string;
  }>;
  /** Rules of the effective package; condition and recommendation carry this workspace's thresholds. */
  rules: Array<{
    id: string; version: number; mode: 'mandatory' | 'optional'; title: string | null; severity: string | null;
    category: string | null; condition: string | null; recommendation: string | null; openFindings: number;
    /** False when this workspace switched the optional rule off. */
    enabled: boolean;
  }>;
  /** Optional rules this workspace switched off. */
  disabledRuleIds: string[];
};
export type CbomCryptoFunctionClass = 'KEY_ESTABLISHMENT' | 'SIGNATURE' | 'ENCRYPTION' | 'HASH_MAC' | 'OTHER';
export type PqcDeadline = { deprecateAfter: string | null; disallowAfter: string | null };
export type PqcPolicyProfile = {
  id: string; name: string; version: number; citationUrl: string | null; description: string | null;
  deadlines: Partial<Record<CbomCryptoFunctionClass, PqcDeadline>>;
  minimumClassicalBits: number; hndlSecrecyYears: number; custom: boolean;
};
export type PqcProfileOverrides = {
  deadlines?: Partial<Record<CbomCryptoFunctionClass, PqcDeadline>>;
  minimumClassicalBits?: number | null; hndlSecrecyYears?: number | null;
};
export type CbomPolicyProfileSelection = {
  profiles: PqcPolicyProfile[]; profileId: string; profileVersion: number; overrides: PqcProfileOverrides;
  maxEvidenceAgeDays: number; effective: PqcPolicyProfile; updatedBy: string | null; updatedAt: string | null; reevaluatedCboms?: number | null;
};
export type CryptoLibraryCatalogEntry = {
  libraryKey: string; displayName: string; purlType: string | null; purlName: string | null;
  cpeVendor: string | null; cpeProduct: string | null; versionScheme: 'SEMVER' | 'NONE';
  mlKemMinVersion: string | null; mlDsaMinVersion: string | null; slhDsaMinVersion: string | null;
  hybridTlsMinVersion: string | null; pqcSupported: boolean; sourceUrl: string; reviewedAt: string;
  catalogVersion: number; note: string | null; assessmentScope?: 'PUBLIC_KEY_PROVIDER' | 'CONTEXT_REQUIRED';
};
export type CryptoLibraryOverrideStatus = 'PQC_READY' | 'UPGRADE_NEEDED' | 'NOT_CRYPTO';
export type CryptoLibraryOverride = {
  purlName: string; status: CryptoLibraryOverrideStatus; note: string | null; updatedBy?: string | null; updatedAt?: string | null;
  mlKemMinVersion?: string | null; mlDsaMinVersion?: string | null; slhDsaMinVersion?: string | null; hybridTlsMinVersion?: string | null;
};
export type CryptoLibraryOverrides = { catalog: CryptoLibraryCatalogEntry[]; overrides: CryptoLibraryOverride[] };

export type PqcState = 'NO_CRYPTO_EVIDENCE' | 'QUANTUM_VULNERABLE' | 'CLASSICALLY_WEAK' | 'IN_TRANSITION' | 'INSUFFICIENT_EVIDENCE' | 'PQC_READY';
export type CryptoLibraryStatus = 'OK' | 'UPGRADE_NEEDED' | 'UNKNOWN' | 'NONE' | 'USAGE_ASSESSED';
export type CbomApplicationReadiness = {
  assetId: string; name: string; identifier: string; type: string; department: string | null; environment: string | null;
  criticality: string | null; ownerTeamId: string | null; ownerTeamName: string | null; state: PqcState;
  noEvidenceReason: 'NO_CBOM' | 'CRYPTO_LIBRARIES_WITHOUT_CBOM' | null;
  vulnerableKeyEstablishment: number; vulnerableSignature: number; weakAlgorithms: number; hndlExposed: boolean;
  confidence: number; nextDeadline: string | null; blockerCount: number; libraryStatus: CryptoLibraryStatus; computedAt: string;
};
export type CbomReadinessBlocker = { kind: string; detail: string };
export type CbomReadinessLibrary = {
  library: string; version: string | null; status: 'OK' | 'UPGRADE_NEEDED' | 'UNKNOWN' | 'USAGE_ASSESSED'; reason: string;
  readyVersion: string | null; libraryKey: string | null;
};
export type CbomApplicationDetail = {
  application: CbomApplicationReadiness;
  /** Counts per function class and quantum class, e.g. {"KEY_ESTABLISHMENT":{"QUANTUM_VULNERABLE":2}}. */
  functionCounts: Partial<Record<CbomCryptoFunctionClass, Record<string, number>>>;
  blockers: CbomReadinessBlocker[]; libraries: CbomReadinessLibrary[]; completeness: number; freshnessDays: number | null;
  coverage: number; sourceBomIds: string[]; newestCbomAt: string | null; profileId: string | null; profileVersion: number | null;
  dataSecrecyYears: number | null;
};
export type CbomApplicationPage = { items: CbomApplicationReadiness[]; nextCursor?: string | null };
export type CbomReadinessFilter = {
  state?: PqcState | ''; department?: string; environment?: string; criticality?: string; ownerTeamId?: string;
  hndl?: boolean; q?: string;
};
export type CbomReadinessSummary = {
  applications: number; states: Record<PqcState, number>; hndlExposed: number; nextDeadline: string | null;
  averageConfidence: number; departments: Array<{ department: string; states: Partial<Record<PqcState, number>>; hndlExposed: number }>;
};

export type CbomReadinessGroupBy = 'department' | 'ownerTeam' | 'environment' | 'businessCriticality';
export type CbomPortfolioReadiness = {
  groupBy: CbomReadinessGroupBy;
  groups: Array<{ group: string; label: string; applications: number; states: Partial<Record<PqcState, number>>; hndlExposed: number; averageConfidence: number }>;
};
export type CbomReadinessTrendPoint = { date: string; states: Partial<Record<PqcState, number>>; hndlExposed: number };
export type CbomFindingMigration = {
  cbomFindingId: string; ruleId: string; functionClass: CbomCryptoFunctionClass | null; profileId: string; profileName: string;
  dueDate: string | null; deprecateAfter: string | null; disallowAfter: string | null; recommendedReplacement: string | null;
  assetId: string | null; applicationState: PqcState | null; hndlExposed: boolean; libraryBlockers: string[];
  campaigns: Array<{ id: string; name: string; status: string }>;
};

function readinessSearch(filter: CbomReadinessFilter, extra: Record<string, string> = {}): string {
  const search = new URLSearchParams();
  Object.entries(filter).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') search.set(key, String(value));
  });
  Object.entries(extra).forEach(([key, value]) => search.set(key, value));
  const text = search.toString();
  return text ? `?${text}` : '';
}

export type CbomRuleConfigurationRequest = {
  versionPolicy: 'FOLLOW_LATEST' | 'PINNED'; pinnedVersion: string | null; parameters: Record<string, number>;
  /** Optional rules to switch off; mandatory rules cannot be disabled. */
  disabledRuleIds: string[];
  reason: string;
};
export type CbomRuleImpactPreview = {
  activeComponents: number; projectedWeakKeyFindings: number; projectedExpiringCertificateFindings: number; safetyBounds: string[];
  fromVersion: string | null; toVersion: string; addedRules: string[]; removedRules: string[]; changedRuleModes: string[];
  changedParameters: Record<string, [number | null, number]>; currentWeakKeyFindings: number; currentExpiringCertificateFindings: number;
};

/** One cryptographic asset reported by a CBOM document, with the findings raised against it. */
export type CbomBomAsset = {
  asset: CbomComponent;
  findings: CbomRiskFinding[];
};

export type IngestionJobAccepted = {
  jobId: string;
  status: string;
  message: string;
  existingJob: boolean;
  retryAfterSeconds: number | null;
};

export type IngestionJob = {
  jobId: string;
  jobType: string;
  sourceType: string;
  assetIdentifier: string;
  status: string;
  requestedBy: string | null;
  requestedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  attemptCount: number;
  failureCode: string | null;
  failureMessage: string | null;
  sbomUploadId: string | null;
  resultJson: string | null;
};

export type IngestionJobPage = {
  items: IngestionJob[];
  page: number;
  size: number;
  totalItems: number;
  totalPages: number;
};

export type BomComponentSummaryItem = {
  directDependencyKeys?: string[];
  vulnerable?: boolean;
  componentId: string;
  packageName: string;
  version: string | null;
  purl: string | null;
  ecosystem: string | null;
  license: string | null;
  assetId: string;
  assetName: string;
  bomTypes: string[];
  isEol: boolean;
  expiredCertificate?: boolean;
  eolDate: string | null;
  criticalCveCount: number;
  highCveCount: number;
  mediumCveCount: number;
  lowCveCount: number;
  totalCveCount: number;
  correlationState: 'APPLICABLE' | 'NOT_APPLICABLE' | 'UNKNOWN' | 'UNCHECKED' | 'NO_MATCH' | 'NOT_EVALUATED' | 'DOCUMENT_LINK';
  riskLevel: string;
  findingCount: number;
  criticalFindingCount: number;
  highFindingCount: number;
  // What BOM evidence says about the component's presence, as opposed to its ACTIVE/RETIRED
  // status. CONFLICTING means one source asserts it is gone while another still reports it,
  // which needs a human to adjudicate. Null for a BOM entry that mapped to no component.
  bomEvidenceState: 'SUPPORTED' | 'CONFLICTING' | 'WITHDRAWN' | 'LEGACY_UNKNOWN' | null;
};

/** A logical BOM source: the thing a replacement upload names. */
export type BomSource = {
  id: string;
  assetId: string | null;
  bomType: string;
  supplier: string | null;
  sourceKey: string | null;
  sourceReference: string | null;
  currentBomId: string | null;
  revision: number;
  completeness: 'PARTIAL' | 'COMPLETE_ASSET_SOFTWARE';
  state: 'ACTIVE' | 'HELD_ENTITLEMENT' | 'DEFERRED';
  createdAt: string | null;
  updatedAt: string | null;
  supportedComponentCount: number;
  withdrawnComponentCount: number;
  latestAssertionBy: string | null;
  latestAssertionAt: string | null;
};

export type ApplicationCveItem = {
  vulnerabilityId: string;
  componentId: string;
  externalId: string;
  severity: string | null;
  cvssScore: number | null;
  epssScore: number | null;
  packageName: string;
  version: string | null;
  lastEvaluatedAt: string | null;
};

export type BomComponentCveSummary = {
  cveId: string;
  externalId: string;
  severity: string | null;
  title: string | null;
  applicabilityState: string;
  epssScore: number | null;
  cvssScore: number | null;
};

export type EolReleaseSummary = {
  cycle: string;
  releaseDate: string | null;
  eolDate: string | null;
  supportEndDate: string | null;
  latestVersion: string | null;
  latestReleaseDate: string | null;
  isEol: boolean;
  isLts: boolean;
};

export type BomComponentDetail = BomComponentSummaryItem & {
  packageGroup: string | null;
  scope: string | null;
  normalizedName: string | null;
  eolSlug: string | null;
  eolCycle: string | null;
  eolSupportEndDate: string | null;
  supportPhase: string | null;
  eolCheckedAt: string | null;
  ingestedAt: string;
  lastObservedAt: string;
  assetIdentifier: string;
  assetType: string | null;
  cves: BomComponentCveSummary[];
  eolReleases: EolReleaseSummary[];
};

export type ApplicationRiskSummary = {
  pqcState?: PqcState | null;
  pqcConfidence?: number | null;
  hndlExposed?: boolean;
  nextPqcDeadline?: string | null;
  cryptoComponents?: number;
  declaredAiComponents?: number;
  cryptoFindingCount?: number;
  cryptoRiskScore?: number;
  evaluationStatus?: 'NOT_EVALUATED' | 'IN_PROGRESS' | 'PARTIAL' | 'EVALUATED' | 'EVALUATED_WITH_GAPS';
  assetId: string;
  assetName: string;
  assetIdentifier: string;
  businessCriticality: string;
  bomTypes: string[];
  totalComponents: number;
  vulnerableComponents: number;
  eolComponents: number;
  expiredCertificates?: number;
  criticalCveCount: number;
  highCveCount: number;
  mediumCveCount: number;
  lowCveCount: number;
  totalCveCount: number;
  riskScore: number;
  riskLevel: string;
  lastIngestedAt: string | null;
  findingCount: number;
};

export type BomInventoryItem = {
  id: string;
  assetId: string;
  bomType: string;
  format: string;
  formatVersion: string;
  specFamily: string;
  documentFormat: string;
  serialNumber: string;
  supplier: string;
  sourceMethod: string;
  sourceType: string;
  sourceSystem: string;
  sourceUrl: string;
  supportLevel: string;
  supported: boolean;
  componentCount: number;
  evidenceCount: number;
  vulnerabilityLinkCount: number;
  correlatedComponentCount: number;
  status: string;
  ingestedAt: string;
  ingestedBy: string;
  // Set by pipeline pushes: the build the push came from and its correlator.
  sourceLabel?: string | null;
  sourceReference?: string | null;
};

export type BomIngestKey = {
  id: string;
  name: string;
  keyPrefix: string;
  state: 'ACTIVE' | 'EXPIRED' | 'REVOKED';
  createdBy: string;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
};

/** `token` is the only time the full key is returned. */
export type CreatedBomIngestKey = { key: BomIngestKey; token: string };

export type BomComponent = {
  id: string;
  name: string;
  version: string;
  purl: string;
  cpe: string;
  license: string;
  supplier: string;
  componentType: string;
  category: string;
  workflowStatus: string;
  vulnerabilityCount: number;
  evidenceCount: number;
  active: boolean;
};

export type BomWorkflowSummary = {
  workflowStatus: string;
  componentCount: number;
};

export type BomInspection = {
  format: string;
  formatVersion: string;
  specFamily: string;
  documentFormat: string;
  supportLevel: string;
  supported: boolean;
  warnings: string[];
};

export type BomSupportEntry = {
  specFamily: string;
  documentFormat: string;
  version: string;
  supportLevel: string;
  supported: boolean;
  notes: string;
};

export type BomSupportMatrix = {
  entries: BomSupportEntry[];
};

export type BomDashboardBreakdownItem = {
  key: string;
  label: string;
  count: number;
};

export type BomDashboard = {
  documentCount: number;
  componentCount: number;
  evidenceCount: number;
  vulnerabilityLinkCount: number;
  correlatedComponentCount: number;
  activeWorkflowCount: number;
  openRemediationCount: number;
  sourceSystemCount: number;
  bomTypes: BomDashboardBreakdownItem[];
  specFamilies: BomDashboardBreakdownItem[];
  sourceSystems: BomDashboardBreakdownItem[];
  workflowStatuses: BomDashboardBreakdownItem[];
};

export type BomLineageItem = {
  id: string;
  previousBomId: string | null;
  supersededBy: string | null;
  bomType: string;
  status: string;
  format: string;
  formatVersion: string;
  specFamily: string;
  documentFormat: string;
  sourceType: string;
  sourceSystem: string;
  sourceReference: string;
  checksumSha256: string;
  componentCount: number;
  ingestedAt: string;
};

export type BomDetail = BomInventoryItem & {
  sourceReference: string;
  checksumSha256: string;
  inspection: BomInspection;
  workflowSummary: BomWorkflowSummary[];
  components: BomComponent[];
};

/** A declared AI-BOM resource (model or dataset) and its deployment-linking state. */
export type AiBomDeclaredResource = {
  id: string;
  sourceId: string;
  bomId: string;
  bomComponentId: string | null;
  resourceKind: 'MODEL' | 'DATASET';
  name: string;
  version: string | null;
  identityKind: 'DIGEST' | 'VERSIONED_IDENTIFIER' | 'SOURCE_SCOPED_REF';
  identityValue: string;
  deploymentState: 'UNVERIFIED' | 'LINKED' | 'AMBIGUOUS';
  linkedArtifactId: string | null;
  linkMethod: 'DIGEST_MATCH' | 'VERSIONED_IDENTIFIER_MATCH' | 'REVIEWED' | null;
  linkReviewedBy: string | null;
  linkReviewedAt: string | null;
  proposedArtifactId: string | null;
  proposedBy: string | null;
  proposedAt: string | null;
  firstDeclaredAt: string;
  lastDeclaredAt: string;
  /** The linked artifact's ownership, read at request time (F1). */
  ownership?: AiOwnershipEnvelope | null;
};

/** AI tools on endpoints: catalogued AI applications in host software inventory, counted per machine. */
export type EndpointAiToolVersion = { version: string; machineCount: number; openFindings: number };

export type EndpointAiTool = {
  key: string;
  name: string;
  aiSoftwareClass: string | null;
  aiSoftwareClassLabel: string | null;
  machineCount: number;
  openFindings: number;
  versions: EndpointAiToolVersion[];
  sources: string[];
  lastObservedAt: string | null;
};

export type EndpointAiToolsSummary = {
  tools: EndpointAiTool[];
  machineCount: number;
  sources: string[];
  truncated: boolean;
  coverageNote: string;
};

export type EndpointAiToolMachine = {
  machineId: string;
  assetId: string;
  assetName: string | null;
  version: string | null;
  sources: string[];
  reportingHosts: number;
  openFindings: number;
  lastObservedAt: string | null;
};

export type EndpointAiToolMachines = { tool: EndpointAiTool; machines: EndpointAiToolMachine[]; truncated: boolean };

export type AiBomCorrelationEvidence = {
  paths: Array<{
    id: string; findingId: string; status: 'ACTIVE' | 'RETIRED'; bomId: string; sourceRevision: number;
    components: Array<{ id: string; ref: string; name: string; version: string | null }>;
    relationshipIds: string[]; terminalComponentId: string | null; matchMethod: string;
    confirmedAt: string; retiredAt: string | null; retirementReason: string | null; uncertain: boolean; lifecycleHistory?: Array<{ status: string; at: string; revision: number }>;
  }>;
  gaps: Array<{ id: string; componentId: string | null; componentRef: string | null; reason: string;
    remediation: string; sourceRevision: number; detectedAt: string }>;
  pathCount: number; gapCount: number; page: number; size: number;
  associationCount?: number;
  associationsWithoutPaths?: Array<{ id: string; findingId: string; status: string; confirmedAt: string | null; retiredAt: string | null;
    retirementReason: string | null; lifecycleHistory: Array<{ status: string; at: string; revision: number }> }>;
};

export type AiBomDeclaredResourceDetail = {
  correlation?: AiBomCorrelationEvidence;
  resource: AiBomDeclaredResource;
  sourceBomType: string | null;
  sourceState: string | null;
  sourceRevision: number;
  /** false = a later BOM replacement was ingested without re-declaring this resource. */
  currentInLatestRevision: boolean;
  component: {
    componentId: string;
    name: string;
    version: string | null;
    purl: string | null;
    license: string | null;
    scope: string | null;
    componentType: string | null;
  } | null;
  completeness: {
    completeness: string | null;
    assertedBy: string | null;
    assertedAt: string | null;
  } | null;
  projection: {
    provenanceProjected: boolean;
    provenanceProjectedAt: string | null;
    bomFormat: string | null;
    specVersion: string | null;
    latestReceiptOperation: string | null;
    latestReceiptCompletedAt: string | null;
  };
};

export type BomSetupAction = {
  category: string;
  priority: string;
  title: string;
  detail: string;
  evidenceId: string;
};

export type VulnIntelSourceStatus = {
  status: 'completed' | 'failed' | 'running' | 'never';
  completedAt?: string;
  recordsInserted: number;
  recordsUpdated: number;
  recordsFetched: number;
  errorMessage?: string;
};
export type VulnIntelSourcesSummary = {
  sources: Record<string, VulnIntelSourceStatus>;
};
import type {
  EolComponentPage,
  EolProductCatalog,
  EolRelease,
  EolSlugSuggestion,
  EolSummary,
  PackageAssetPage,
  PackageEolStatusPage,
  UnresolvedEolMappingPage
} from '../features/eol/types';
import type {
  SoftwareIdentityCoverage,
  SoftwareIdentityDetail,
  SoftwareIdentityFunnel,
  SoftwareIdentityMetadata,
  SoftwareIdentityMetadataRequest,
  SoftwareIdentityPage,
  VulnRepoSoftwareAssetsDetail
} from '../features/software-identities/types';
import type {
  CampaignCreateRequest,
  CampaignDetail,
  CampaignException,
  CampaignExceptionRequest,
  CampaignExceptionStatus,
  CampaignMemberPage,
  CampaignMemberQuery,
  CampaignPreview,
  CampaignReconciliation,
  CampaignOwnerGrouping,
  CampaignNote,
  CampaignNotifyGroupRequest,
  CampaignStatus,
  CampaignSummary,
  CampaignWatchlistEntryUpdateRequest,
} from '../features/campaigns/types';
import type { OwnerBucket } from '../features/campaigns/ownership';
import type { OccurrenceAssignmentPreview, OccurrenceAssignmentRequest, OccurrenceKind } from '../features/ownership/occurrenceTypes';
import type { OwnershipPrincipal } from '../features/ownership/types';

export type CampaignAdvisory = {
  title: string;
  cveId: string;
  severity: string;
  type: string;
  publishedDate: string | null;
  summary: string;
};

export type CampaignAiResponse = {
  text: string | null;
  advisories: CampaignAdvisory[] | null;
  generatedAt: string;
};
import { resolveApiBase } from './base';
import { getManagedPlatformWorkspace, getManagedWorkspace, managedBrowserAuthEnabled } from '../features/auth/managedSession';
import type {
  AiArtifactSummary,
  AiAssessmentProcessing,
  AiProvider,
  AiSecurityArtifact,
  AiSecurityConnectionTest,
  AiSecurityConnectorConfig,
  AiSecurityAzureConnectionTest,
  AiSecurityAzureConnector,
  AiSecurityAzureCredentialProfile,
  AiSecurityAzureFoundryConfig,
  AiSecurityAzureRequirements,
  AiSecurityAwsPreflight,
  AiSecurityAwsRequirements,
  AiAgentExecutionEvent,
  AiAgentExecutionPage,
  CopilotStudioConnector,
  AiSecurityConnectorFeatureFlag,
  AiActivityEvidence,
  AiSecurityFinding,
  AiSecurityGraph,
  AiSecurityPage,
  AiSecurityPolicy,
  AiSecurityRun,
  AiSecurityScope,
  AiSecuritySummary,
  AiSeverityGrid,
  AiTopRiskArtifact,
  AiGridSystem,
  AiGridCoverage,
  AiGridCoverageDimension,
  AiFrameworkCoverage,
  AiFrameworkDefinition,
  AiRuntimeTelemetryReadiness,
  AiGridPolicyAssessmentStateSummary,
  AiGridPolicy,
  AiGridPolicyDistribution,
  AiGridShippingStatus,
  AiGridPolicyRollout,
  AiGridPlatformPolicyDetail,
  AiGridPolicyReleaseReadiness,
  AiGridPhase1CertificationReadiness,
  AiGridPhase1CorpusBootstrap,
  AiGridPhase1CorpusReadiness,
  AiGridPhase1CorpusCertification,
  AiGridPhase1PreviewCertificationProfile,
  AiGridPhase1PreviewStatus,
  AiGridPolicySelection,
  AiGridBulkPolicySelectionResult,
  AiOwnershipEnvelope,
  AiGridRunMetrics,
  AiGridPolicyExecutionResult,
  AiGridExposurePage,
  AiGridExposureDetail,
  AiExposureIntelligenceOverview,
  AiExposurePriority,
  AiHealthProblem,
  AiActionQueueItem,
  AiAssetPosture,
  PolicyAssistExplanation,
  PolicyConfiguration,
  PolicyExceptionOverride,
  PolicyScopeCondition,
  PolicyScopeMode,
} from '../features/ai-security/types';

const API_BASE = resolveApiBase();

/** Absolute API base for documentation snippets; a relative base is resolved against this origin. */
export function absoluteApiBase(): string {
  if (/^https?:\/\//i.test(API_BASE)) return API_BASE;
  return `${typeof window === 'undefined' ? '' : window.location.origin}${API_BASE}`;
}
const API_KEY = import.meta.env.DEV ? (import.meta.env.VITE_API_KEY ?? 'change-me-in-prod') : '';
const CREATOR_KEY = import.meta.env.DEV ? (import.meta.env.VITE_CREATOR_KEY ?? 'local-creator') : '';
const DEFAULT_TENANT_ID = import.meta.env.DEV ? (import.meta.env.VITE_TENANT_ID ?? '1') : '';
const DEFAULT_USER_ID = import.meta.env.DEV ? (import.meta.env.VITE_USER_ID ?? 'local-analyst') : '';
const STATIC_AUTH_TOKEN = import.meta.env.DEV ? (import.meta.env.VITE_AUTH_TOKEN ?? '') : '';
const AUTH_TOKEN_STORAGE_KEY = 'vulnwatch.authToken';

export type TestPersona = {
  key: string;
  label: string;
  subject: string;
  tenantSlug: string | null;
  tenantName: string | null;
  roles: string[];
};

export type TestPersonaToken = {
  token: string;
  tokenType: 'Bearer';
  expiresAt: string;
  persona: TestPersona;
};

type ApiErrorPayload = {
  code?: string;
  error?: string;
  message?: string;
  fields?: Record<string, string>;
};

function isJwtAuthFailure(status: number, payload?: ApiErrorPayload, fallbackText?: string): boolean {
  if (status !== 401 && status !== 403) {
    return false;
  }
  const combined = [
    payload?.code,
    payload?.error,
    payload?.message,
    fallbackText,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  const tokenFailure = combined.includes('invalid jwt')
    || combined.includes('jwt')
    || combined.includes('token expired')
    || combined.includes('expired token')
    || combined.includes('invalid token')
    || combined.includes('token invalid')
    || combined.includes('bearer token');
  if (tokenFailure) {
    return true;
  }
  return status === 401 && combined.includes('unauthorized');
}

function handleJwtAuthFailure(): void {
  clearStoredAuthToken();
  if (typeof window === 'undefined') {
    return;
  }
  const next = `${window.location.pathname}${window.location.search}${window.location.hash}`;
  const isLoginPage = window.location.pathname === '/login';
  if (!isLoginPage) {
    window.location.assign(`/login?next=${encodeURIComponent(next)}`);
  }
}

function formatApiError(payload: ApiErrorPayload, fallback: string): string {
  const baseMessage = payload.error || payload.message || fallback;
  const codePrefix = payload.code ? `[${payload.code}] ` : '';
  if (!payload.fields || Object.keys(payload.fields).length === 0) {
    return `${codePrefix}${baseMessage}`;
  }
  const fieldDetails = Object.entries(payload.fields)
    .map(([field, msg]) => `${field}: ${msg}`)
    .join(', ');
  return `${codePrefix}${baseMessage} (${fieldDetails})`;
}

export class ApiError extends Error {
  constructor(message: string, public readonly status: number, public readonly body?: unknown) {
    super(message);
    this.name = 'ApiError';
  }
}

async function parseApiError(response: Response): Promise<Error> {
  const fallback = `Request failed (${response.status})`;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    try {
      const payload = await response.json() as ApiErrorPayload;
      if (!managedBrowserAuthEnabled && isJwtAuthFailure(response.status, payload)) {
        handleJwtAuthFailure();
      }
      return new ApiError(formatApiError(payload, fallback), response.status, payload);
    } catch {
      return new ApiError(fallback, response.status);
    }
  }

  const text = (await response.text()).trim();
  if (!managedBrowserAuthEnabled && isJwtAuthFailure(response.status, undefined, text)) {
    handleJwtAuthFailure();
  }
  return new ApiError(text || fallback, response.status);
}

/**
 * The fresh preview carried by a 409 `TICKET_ROUTING_CHANGED` response (Phase 0B §4.9), or null for any other error.
 * The caller shows it and asks for a new confirmation; it never retries on its own.
 */
export function ticketRoutingChangedPreview(error: unknown): TicketPreview | null {
  if (!(error instanceof ApiError) || error.status !== 409) return null;
  const body = error.body as { code?: string; preview?: TicketPreview } | undefined;
  return body?.code === 'TICKET_ROUTING_CHANGED' && body.preview ? body.preview : null;
}

export function getStoredAuthToken(): string {
  return typeof window === 'undefined' ? '' : window.localStorage.getItem(AUTH_TOKEN_STORAGE_KEY) ?? '';
}

export function setStoredAuthToken(token: string): void {
  if (typeof window === 'undefined') {
    return;
  }
  const normalized = token.trim();
  if (normalized.length === 0) {
    window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
    return;
  }
  window.localStorage.setItem(AUTH_TOKEN_STORAGE_KEY, normalized);
}

export function clearStoredAuthToken(): void {
  if (typeof window !== 'undefined') {
    window.localStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
  }
}

function applyAuthHeaders(headers: Headers): void {
  const authToken = getStoredAuthToken().trim() || STATIC_AUTH_TOKEN.trim();
  if (authToken.length > 0) {
    headers.set('Authorization', `Bearer ${authToken}`);
    return;
  }
  if (API_KEY.trim().length > 0) {
    headers.set('X-API-Key', API_KEY.trim());
  }
  if (CREATOR_KEY.trim().length > 0) {
    headers.set('X-Creator-Key', CREATOR_KEY);
  }
  if (DEFAULT_TENANT_ID.trim().length > 0) {
    headers.set('X-Tenant-ID', DEFAULT_TENANT_ID.trim());
  }
  if (DEFAULT_USER_ID.trim().length > 0) {
    headers.set('X-User-ID', DEFAULT_USER_ID.trim());
  }
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length < 2) {
    return null;
  }
  try {
    const normalized = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
    return JSON.parse(atob(padded)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function extractTokenRoles(payload: Record<string, unknown>): string[] {
  const directRoles = Array.isArray(payload.roles) ? payload.roles : null;
  if (directRoles) {
    return directRoles.map(String);
  }

  for (const [claimName, value] of Object.entries(payload)) {
    if (!claimName.endsWith('/roles') || !Array.isArray(value)) {
      continue;
    }
    return value.map(String);
  }

  return [];
}

function currentPlatformTenantId(): string | null {
  if (managedBrowserAuthEnabled) return getManagedPlatformWorkspace();
  const token = getStoredAuthToken().trim() || STATIC_AUTH_TOKEN.trim();
  if (!token) {
    return null;
  }
  const payload = decodeJwtPayload(token);
  if (!payload) {
    return null;
  }
  const rawRoles = extractTokenRoles(payload);
  const roles = rawRoles.map((role) => role.replace(/^ROLE_/, '').toUpperCase());
  if (!roles.includes('PLATFORM_OWNER')) {
    return null;
  }
  const tenantId = String(payload.active_tenant_id ?? payload.tenant_id ?? '').trim();
  return tenantId || null;
}

function shouldConfirmPlatformAction(path: string, method: string): boolean {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase())) {
    return false;
  }
  if (path.startsWith('/auth/')) {
    return false;
  }
  const sensitivePrefixes = [
    '/tenants/',
    '/service-accounts',
    '/connectors/aws-discovery',
    '/connectors/servicenow-cmdb',
    '/connectors/sccm-cmdb',
    '/connectors/vulnerability-sources',
    '/github-sbom-sources',
    '/suppression-rules',
    '/risk-policy',
    '/findings',
    '/cve-detail',
    '/operations/quality/issues/',
    '/inventory/software-identities/',
  ];
  return sensitivePrefixes.some((prefix) => path.startsWith(prefix));
}

function buildApiHeaders(base?: HeadersInit, includeJsonContentType = true, workspace?: string | null): Headers {
  const headers = new Headers(base ?? {});
  if (includeJsonContentType) {
    headers.set('Content-Type', 'application/json');
  }
  if (managedBrowserAuthEnabled) {
    const tenantId = workspace === undefined ? getManagedWorkspace() : workspace;
    headers.delete('Authorization');
    if (tenantId) headers.set('X-Scout-Workspace', tenantId);
    else headers.delete('X-Scout-Workspace');
  } else {
    applyAuthHeaders(headers);
  }
  return headers;
}

function recordApiTiming(path: string, method: string, durationMs: number, status: number) {
  const safePath = telemetryPath(path);
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('scout:api-request', {
      detail: {
        path: safePath,
        method,
        durationMs,
        status,
      }
    }));
  }

  Sentry.addBreadcrumb({
    category: 'api',
    level: status >= 400 ? 'warning' : 'info',
    message: 'API request',
    data: { path: safePath, method, status, durationMs }
  });
}

async function addManagedCsrf(headers: Headers) {
  const csrf = await publicRequest<{ headerName: string; token: string }>('/auth/csrf');
  headers.set(csrf.headerName, csrf.token);
}

async function request<T>(path: string, options?: RequestInit, workspace?: string | null): Promise<T> {
  const headers = buildApiHeaders(options?.headers, true, workspace);
  const method = options?.method?.toUpperCase() ?? 'GET';
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const platformTenantId = typeof window === 'undefined' ? null : currentPlatformTenantId();
  if (platformTenantId && shouldConfirmPlatformAction(path, method)) {
    const confirmed = window.confirm(`Confirm action for tenant ${platformTenantId} as Platform Owner.`);
    if (!confirmed) {
      throw new Error('Action cancelled');
    }
    headers.set('X-Platform-Action-Confirm', 'true');
    headers.set('X-Platform-Action-Tenant', platformTenantId);
    headers.set('X-Platform-Action-Time', new Date().toISOString());
  }
  if (managedBrowserAuthEnabled && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    await addManagedCsrf(headers);
  }
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: 'include'
  });
  const endedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  recordApiTiming(
    path,
    method,
    Math.round(endedAt - startedAt),
    response.status
  );

  if (!response.ok) {
    if (managedBrowserAuthEnabled && response.status === 401 && path !== '/me' && path !== '/auth/context'
      && !path.startsWith('/auth/managed/')) {
      handleJwtAuthFailure();
    }
    throw await parseApiError(response);
  }

  if (response.status === 204) {
    return undefined as T;
  }
  const contentType = response.headers.get('content-type') ?? '';
  if (!contentType.includes('application/json')) {
    return undefined as T;
  }
  return response.json();
}

export { request as apiRequest };

async function publicRequest<T>(path: string, options?: RequestInit): Promise<T> {
  const headers = new Headers(options?.headers ?? {});
  if (!(options?.body instanceof FormData)) {
    headers.set('Content-Type', 'application/json');
  }
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: 'include'
  });
  if (!response.ok) {
    throw await parseApiError(response);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  const contentType = response.headers.get('content-type') ?? '';
  return contentType.includes('application/json') ? response.json() : undefined as T;
}

function buildFindingsSearchParams(params?: FindingsFilterModel): URLSearchParams {
  const searchParams = new URLSearchParams();
  if (params?.groupField) searchParams.set('groupField', params.groupField);
  if (params?.groupValue != null) searchParams.set('groupValue', params.groupValue);
  if (params?.page != null) searchParams.set('page', String(params.page));
  if (params?.size != null) searchParams.set('size', String(params.size));
  if (params?.cursor && params.cursor.trim().length > 0) searchParams.set('cursor', params.cursor.trim());
  if (params?.limit != null) searchParams.set('limit', String(params.limit));
  if (params?.queueKey && params.queueKey.trim().length > 0) searchParams.set('queueKey', params.queueKey.trim());
  params?.severity?.forEach((value) => searchParams.append('severity', value));
  params?.status?.forEach((value) => searchParams.append('status', value));
  params?.decisionState?.forEach((value) => searchParams.append('decisionState', value));
  params?.creationSource?.forEach((value) => searchParams.append('creationSource', value));
  params?.matchMethod?.forEach((value) => searchParams.append('matchMethod', value));
  params?.vexStatus?.forEach((value) => searchParams.append('vexStatus', value));
  params?.vexFreshness?.forEach((value) => searchParams.append('vexFreshness', value));
  params?.vexProvider?.forEach((value) => searchParams.append('vexProvider', value));
  if (params?.minConfidence != null) searchParams.set('minConfidence', String(params.minConfidence));
  if (params?.vulnerabilityId && params.vulnerabilityId.trim().length > 0) searchParams.set('vulnerabilityId', params.vulnerabilityId.trim());
  if (params?.packageName && params.packageName.trim().length > 0) searchParams.set('packageName', params.packageName.trim());
  if (params?.ecosystem && params.ecosystem.trim().length > 0) searchParams.set('ecosystem', params.ecosystem.trim());
  if (params?.assigneePrincipalId) searchParams.set('assigneePrincipalId', params.assigneePrincipalId);
  if (params?.unassignedOnly != null) searchParams.set('unassignedOnly', String(params.unassignedOnly));
  if (params?.incidentLinked != null) searchParams.set('incidentLinked', String(params.incidentLinked));
  if (params?.dueDateBand) searchParams.set('dueDateBand', params.dueDateBand);
  if (params?.assetName && params.assetName.trim().length > 0) searchParams.set('assetName', params.assetName.trim());
  if (params?.patchAvailable != null) searchParams.set('patchAvailable', String(params.patchAvailable));
  if (params?.suppressedUntilBand) searchParams.set('suppressedUntilBand', params.suppressedUntilBand);
  params?.assetType?.forEach((value) => searchParams.append('assetType', value));
  params?.findingKind?.forEach((value) => searchParams.append('findingKind', value));
  params?.affectedAiResourceId?.forEach((value) => searchParams.append('affectedAiResourceId', value));
  if (params?.hasAffectedAiResource != null) searchParams.set('hasAffectedAiResource', String(params.hasAffectedAiResource));
  if (params?.malicious != null) searchParams.set('malicious', String(params.malicious));
  if (params?.aiSoftware != null) searchParams.set('aiSoftware', String(params.aiSoftware));
  if (params?.ownerTeamId) searchParams.set('ownerTeamId', params.ownerTeamId);
  if (params?.ownershipStatus) searchParams.set('ownershipStatus', params.ownershipStatus);
  params?.exceptionType?.forEach((value) => searchParams.append('exceptionType', value));
  params?.exceptionState?.forEach((value) => searchParams.append('exceptionState', value));
  if (params?.suppressionRuleId) searchParams.set('suppressionRuleId', params.suppressionRuleId);
  if (params?.expiringSoon) {
    searchParams.set('expiringSoon', 'true');
    if (params.expiringSoonDays != null) searchParams.set('expiringSoonDays', String(params.expiringSoonDays));
  }
  return searchParams;
}

export interface ComponentFindingApplicationScope {
  applicationId: string; applicationName: string; observedVersions: string[]; affectedVersions: string[];
  cves: string[]; exposureCount: number; existingFindingId: string | null; skippedReason: string | null;
}
export interface ComponentFindingRequest { componentId: string; applicationIds: string[]; componentIds: string[]; title?: string; priority?: string; dueAt?: string; tags?: string[]; notes?: string }
export interface ComponentFindingPreview { packageName: string; applications: ComponentFindingApplicationScope[]; findingCount: number; exposureCount: number }
export const api = {
  previewComponentFindings: (payload: ComponentFindingRequest) => request<ComponentFindingPreview>('/bom/component-findings/preview', { method: 'POST', body: JSON.stringify(payload) }),
  createComponentFindings: (payload: ComponentFindingRequest) => request<{ createdCount: number; updatedCount: number; reopenedCount: number; findingIds: string[]; skippedApplications: ComponentFindingApplicationScope[] }>('/bom/component-findings', { method: 'POST', body: JSON.stringify(payload) }),
  createDemoRequest: (payload: DemoRequestCreateRequest) => publicRequest<DemoRequest>('/demo-requests', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  listAssignmentGroups: () => request<string[]>('/cve-detail/servicenow/assignment-groups'),
  validateDemoInvite: (token: string) => publicRequest<DemoInviteValidationResponse>('/demo-invites/validate', {
    method: 'POST', body: JSON.stringify({ token })
  }),
  acceptDemoInvite: (token: string) => publicRequest<DemoInviteValidationResponse>('/demo-invites/accept', {
    method: 'POST', body: JSON.stringify({ token })
  }),
  validateTenantInvite: (token: string) => publicRequest<TenantInviteValidationResponse>('/tenant-invites/validate', {
    method: 'POST', body: JSON.stringify({ token })
  }),
  acceptTenantInvite: (token: string) => publicRequest<TenantInviteValidationResponse>('/tenant-invites/accept', {
    method: 'POST', body: JSON.stringify({ token })
  }),
  getDemoStatus: () => request<DemoStatus>('/demo/status'),
  listDemoRequests: () => request<DemoRequest[]>('/platform/demo-requests'),
  approveDemoRequest: (requestId: string, addDemoData = false) => request<DemoRequest>(`/platform/demo-requests/${requestId}/approve`, {
    method: 'POST',
    body: JSON.stringify({ addDemoData })
  }),
  seedTenantDemoData: (tenantId: string) => request<unknown>(`/platform/tenants/${encodeURIComponent(tenantId)}/demo-data`, {
    method: 'POST'
  }),
  rejectDemoRequest: (requestId: string, reason?: string) => request<DemoRequest>(`/platform/demo-requests/${requestId}/reject`, {
    method: 'POST',
    body: JSON.stringify({ reason: reason ?? '' })
  }),
  resendDemoInvite: (requestId: string) => request<DemoInvite>(`/platform/demo-requests/${requestId}/resend-invite`, { method: 'POST' }),
  issueDemoSetupLink: (requestId: string) => request<DemoSetupLink>(`/platform/demo-requests/${requestId}/issue-setup-link`, { method: 'POST' }),
  deleteDemoRequest: (requestId: string) => request<void>(`/platform/demo-requests/${requestId}`, { method: 'DELETE' }),
  getDashboard: () => request<Dashboard>('/dashboard'),
  getExposureSummary: () => request<Pick<Dashboard, 'openFindings' | 'criticalFindings' | 'openCritical' | 'openHigh' | 'openMedium' | 'openLow' | 'averageOpenRiskScore' | 'topAssetsAtRisk'>>('/dashboard/exposure-summary'),
  getVulnRepoDashboard: () => request<VulnRepoDashboard>('/vuln-repo/dashboard'),
  getPlatformVulnRepoDashboard: () => request<VulnRepoDashboard>('/platform/vuln-repo/dashboard'),
  getPlatformVulnSourceStats: () => request<PlatformVulnSourceStats>('/platform/vuln-repo/source-stats'),
  getPlatformVulnIntelDetail: (externalId: string) => request<PlatformVulnIntelDetail>(`/platform/vuln-repo/intel/${encodeURIComponent(externalId)}?includeObservations=false`),
  getPlatformVulnIntelObservations: (externalId: string, afterId?: string) => {
    const params = new URLSearchParams({ size: '25' });
    if (afterId) params.set('afterId', afterId);
    return request<PlatformObservationPage>(`/platform/vuln-repo/intel/${encodeURIComponent(externalId)}/observations?${params}`);
  },
  listApplicableSoftware: (params?: { page?: number; size?: number }) => {
    const searchParams = new URLSearchParams();
    if (params?.page != null) searchParams.set('page', String(params.page));
    if (params?.size != null) searchParams.set('size', String(params.size));
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<ApplicableSoftwarePage>(`/dashboard/applicable-software${suffix}`);
  },
  listImpactedCves: (params?: { page?: number; size?: number }) => {
    const searchParams = new URLSearchParams();
    if (params?.page != null) searchParams.set('page', String(params.page));
    if (params?.size != null) searchParams.set('size', String(params.size));
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<ImpactedCvePage>(`/dashboard/impacted-cves${suffix}`);
  },
  getCveInventoryMap: (limit = 5) => request<DashboardCveInventoryMap>(`/dashboard/cve-inventory-map?limit=${limit}`),
  getGridExposure: () => request<GridExposure>('/dashboard/grid-exposure'),
  listFindings: (params?: FindingsFilterModel) => {
    const searchParams = buildFindingsSearchParams(params);
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<FindingPage>(`/findings${suffix}`);
  },
  getFinding: (findingId: string) => request<Finding>(`/findings/${encodeURIComponent(findingId)}`),
  getFindingExceptionSummary: (findingId: string) =>
    request<FindingExceptionSummary>(`/findings/${encodeURIComponent(findingId)}/exception`),
  listFindingSuppressionRequests: () => request<FindingSuppressionRequest[]>('/findings/suppression-requests'),
  requestFindingSuppression: (findingId: string, payload: FindingSuppressionRequestCreate) =>
    request<FindingSuppressionRequest>(`/findings/${encodeURIComponent(findingId)}/suppression-requests`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  suppressFindingDirectly: (findingId: string, payload: FindingSuppressionRequestCreate) =>
    request<void>(`/findings/${encodeURIComponent(findingId)}/suppress`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  decideFindingSuppression: (requestId: string, payload: FindingSuppressionDecision) =>
    request<FindingSuppressionRequest>(`/findings/suppression-requests/${encodeURIComponent(requestId)}/decision`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateFindingVerification: (findingId: string, payload: FindingVerificationRequest) =>
    request<FindingVerificationResponse>(`/findings/${encodeURIComponent(findingId)}/verify`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getFindingGroups: (field: string, params?: FindingsFilterModel) => {
    const search = buildFindingsSearchParams(params);
    search.set('field', field);
    return request<Array<{ key: string; count: number }>>(`/findings/groups?${search.toString()}`);
  },
  getFindingSummary: (params?: FindingsFilterModel) => {
    const searchParams = buildFindingsSearchParams(params);
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<FindingSummary>(`/findings/summary${suffix}`);
  },
  getFindingDistributions: (params?: FindingsFilterModel) => {
    const searchParams = buildFindingsSearchParams(params);
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<FindingDistributions>(`/findings/distributions${suffix}`);
  },
  getFindingBacklogHealth: (params?: FindingsFilterModel) => {
    const searchParams = buildFindingsSearchParams(params);
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<FindingBacklogHealth>(`/findings/backlog-health${suffix}`);
  },
  getFindingProjectionStatus: () => request<FindingProjectionStatus>('/findings/projection-status'),
  rebuildFindingProjection: () => request<FindingProjectionStatus>('/findings/projection-rebuild', { method: 'POST' }),
  listFindingQueues: () => request<FindingQueueDefinition[]>('/findings/queues'),
  getFindingQueue: (queueKey: string) => request<FindingQueueDefinition>(`/findings/queues/${encodeURIComponent(queueKey)}`),
  createFindingQueue: (payload: FindingQueueUpsertRequest) => request<FindingQueueDefinition>('/findings/queues', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  updateFindingQueue: (queueRef: string, payload: FindingQueueUpsertRequest) => request<FindingQueueDefinition>(
    `/findings/queues/${encodeURIComponent(queueRef)}`,
    {
      method: 'PUT',
      body: JSON.stringify(payload)
    }
  ),
  duplicateFindingQueue: (queueRef: string) => request<FindingQueueDefinition>(
    `/findings/queues/${encodeURIComponent(queueRef)}/duplicate`,
    { method: 'POST' }
  ),
  setDefaultFindingQueue: (queueRef: string) => request<void>(
    `/findings/queues/${encodeURIComponent(queueRef)}/default`,
    { method: 'POST' }
  ),
  deleteFindingQueue: (queueRef: string) => request<void>(
    `/findings/queues/${encodeURIComponent(queueRef)}`,
    { method: 'DELETE' }
  ),
  listFindingFilters: () => request<FindingFilterValues>('/findings/filters'),
  getOperationalDashboard: () => request<OperationalDashboard>('/operations/dashboard'),
  getOperationalOverview: () => request<OperationalSectionResponse<OperationalDashboard['executiveHealth']>>('/operations/overview'),
  getOperationalIngestionEfficiency: () => request<OperationalSectionResponse<OperationalDashboard['ingestionEfficiency']>>('/operations/ingestion-efficiency'),
  getOperationalNormalizationQuality: () => request<OperationalSectionResponse<OperationalDashboard['normalizationQuality']>>('/operations/normalization-quality'),
  getEcosystemMatchRates: () => request<EcosystemMatchRateReport>('/operations/ecosystem-match-rates'),
  getOperationalCorrelationEffectiveness: () => request<OperationalSectionResponse<OperationalDashboard['correlationEffectiveness']>>('/operations/correlation-effectiveness'),
  getOperationalNoiseLifecycle: () => request<OperationalSectionResponse<OperationalDashboard['noiseLifecycle']>>('/operations/noise-lifecycle'),
  getOperationalApiReadPath: () => request<OperationalSectionResponse<OperationalDashboard['apiReadPath']>>('/operations/api-read-path'),
  getOperationalFreshnessDrift: () => request<OperationalSectionResponse<OperationalDashboard['freshnessDrift']>>('/operations/freshness-drift'),
  getOperationalMetricCatalog: () => request<OperationalSectionResponse<OperationalDashboard['metricCatalog']>>('/operations/metric-catalog'),
  getOperationalPerformanceScorecard: () => request<PerformanceScorecard>('/operations/performance-scorecard'),
  getOperationalTenantAttention: () => request<TenantAttentionRow[]>('/operations/tenant-attention'),
  getOperationalConnectorIssues: () => request<ConnectorIssueGroup[]>('/operations/connector-issues'),
  getOperationalQualitySummary: () => request<OperationalQualitySummary>('/operations/quality/summary'),
  listOperationalQualityIssues: (
    params?: {
      domain?: string;
      issueType?: string;
      severity?: string;
      affectsActiveFindings?: boolean;
      assetType?: Array<'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE'>;
      sourceSystem?: string[];
      ecosystem?: string[];
      query?: string;
      page?: number;
      size?: number;
    }
  ) => {
    const searchParams = new URLSearchParams();
    if (params?.domain) searchParams.set('domain', params.domain);
    if (params?.issueType) searchParams.set('issueType', params.issueType);
    if (params?.severity) searchParams.set('severity', params.severity);
    if (params?.affectsActiveFindings != null) searchParams.set('affectsActiveFindings', String(params.affectsActiveFindings));
    params?.assetType?.forEach((value) => searchParams.append('assetType', value));
    params?.sourceSystem?.forEach((value) => searchParams.append('sourceSystem', value));
    params?.ecosystem?.forEach((value) => searchParams.append('ecosystem', value));
    if (params?.query && params.query.trim().length > 0) searchParams.set('query', params.query.trim());
    if (params?.page != null) searchParams.set('page', String(params.page));
    if (params?.size != null) searchParams.set('size', String(params.size));
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<OperationalQualityIssuePage>(`/operations/quality/issues${suffix}`);
  },
  getOperationalQualityIssue: (issueId: string) => request<OperationalQualityIssueDetail>(
    `/operations/quality/issues/${encodeURIComponent(issueId)}`
  ),
  getOperationalQualityFilters: () => request<OperationalQualityFilterValues>('/operations/quality/filters'),
  getNormalizationImpact: (issueId: string) =>
    request<ClusterImpactResult>(
      `/operations/quality/issues/${encodeURIComponent(issueId)}/normalize/impact`
    ),
  applyNormalizationOverride: (issueId: string, payload: NormalizationOverridePayload) =>
    request<{ issueId: string; overrideActive: boolean; actor: string }>(
      `/operations/quality/issues/${encodeURIComponent(issueId)}/normalize`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  revokeNormalizationOverride: (issueId: string) =>
    request<{ issueId: string; overrideActive: boolean; actor: string }>(
      `/operations/quality/issues/${encodeURIComponent(issueId)}/normalize`,
      { method: 'DELETE' }
    ),
  applyCorrelationOverride: (issueId: string, payload: CorrelationOverridePayload) =>
    request<{ issueId: string; overrideActive: boolean; actor: string }>(
      `/operations/quality/issues/${encodeURIComponent(issueId)}/correlate`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  revokeCorrelationOverride: (issueId: string) =>
    request<{ issueId: string; overrideActive: boolean; actor: string }>(
      `/operations/quality/issues/${encodeURIComponent(issueId)}/correlate`,
      { method: 'DELETE' }
    ),
  searchSoftwareIdentities: (q: string, limit = 10) =>
    request<SoftwareIdentitySearchResult[]>(
      `/operations/software-identities/search?q=${encodeURIComponent(q)}&limit=${limit}`
    ),
  getSloStatus: () => request<SloStatus>('/slo/status'),
  listAssets: () => request<Asset[]>('/assets'),
  listHostOverview: (signal?: AbortSignal) => request<Array<{ assetId: string; operatingSystem: string; openFindingCount: number }>>('/assets/hosts/overview', { signal }),
  getHostAssetDetail: (assetId: string, params?: { sourceSystem?: string }) => {
    const searchParams = new URLSearchParams();
    if (params?.sourceSystem && params.sourceSystem.trim().length > 0) {
      searchParams.set('sourceSystem', params.sourceSystem.trim());
    }
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<HostAssetDetail>(`/assets/hosts/${encodeURIComponent(assetId)}${suffix}`);
  },
  listInventoryComponents: (
    params?: {
      assetType?: Array<'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE'>;
      componentStatus?: Array<'ACTIVE' | 'RETIRED'>;
      sourceSystem?: string[];
      ecosystem?: string[];
      reviewCategory?: string[];
      query?: string;
      /** Owner filters need CLOUD_BOM canonical; the server answers 409 before that. */
      ownerTeamId?: string;
      ownershipStatus?: 'OWNED' | 'UNOWNED' | 'CONFLICT';
      page?: number;
      size?: number;
    }
  ) => {
    const searchParams = new URLSearchParams();
    params?.assetType?.forEach((value) => searchParams.append('assetType', value));
    params?.componentStatus?.forEach((value) => searchParams.append('componentStatus', value));
    params?.sourceSystem?.forEach((value) => searchParams.append('sourceSystem', value));
    params?.ecosystem?.forEach((value) => searchParams.append('ecosystem', value));
    params?.reviewCategory?.forEach((value) => searchParams.append('reviewCategory', value));
    if (params?.query && params.query.trim().length > 0) searchParams.set('query', params.query.trim());
    if (params?.ownerTeamId) searchParams.set('ownerTeamId', params.ownerTeamId);
    if (params?.ownershipStatus) searchParams.set('ownershipStatus', params.ownershipStatus);
    if (params?.page != null) searchParams.set('page', String(params.page));
    if (params?.size != null) searchParams.set('size', String(params.size));
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<InventoryComponentPage>(`/inventory/components${suffix}`);
  },
  listInventoryComponentFilters: () => request<InventoryComponentFilterValues>('/inventory/components/filters'),
  listSoftwareIdentities: (
    params?: {
      assetType?: Array<'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE'>;
      sourceSystem?: string[];
      ecosystem?: string[];
      lifecycle?: 'eol' | 'near-eol' | 'unknown' | 'supported';
      mappingState?: 'needs-review' | 'mapped' | 'manual' | 'automatic';
      coverage?: SoftwareIdentityCoverage;
      operatingSystem?: string;
      query?: string;
      page?: number;
      size?: number;
    }
  ) => {
    const searchParams = new URLSearchParams();
    params?.assetType?.forEach((value) => searchParams.append('assetType', value));
    params?.sourceSystem?.forEach((value) => searchParams.append('sourceSystem', value));
    params?.ecosystem?.forEach((value) => searchParams.append('ecosystem', value));
    if (params?.lifecycle) searchParams.set('lifecycle', params.lifecycle);
    if (params?.mappingState) searchParams.set('mappingState', params.mappingState);
    if (params?.coverage) searchParams.set('coverage', params.coverage);
    if (params?.operatingSystem && params.operatingSystem.trim().length > 0) searchParams.set('operatingSystem', params.operatingSystem.trim());
    if (params?.query && params.query.trim().length > 0) searchParams.set('query', params.query.trim());
    if (params?.page != null) searchParams.set('page', String(params.page));
    if (params?.size != null) searchParams.set('size', String(params.size));
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<SoftwareIdentityPage>(`/inventory/software-identities${suffix}`);
  },
  getSoftwareIdentityFunnel: () => request<SoftwareIdentityFunnel>('/inventory/software-identities/funnel'),
  getSoftwareIdentityFindings: (softwareIdentityId: string, page = 0, size = 50) =>
    request<FindingPage>(`/inventory/software-identities/${encodeURIComponent(softwareIdentityId)}/findings?page=${page}&size=${size}`),
  getSoftwareIdentityDetail: (softwareIdentityId: string) => request<SoftwareIdentityDetail>(
    `/inventory/software-identities/${encodeURIComponent(softwareIdentityId)}`
  ),
  getSoftwareIdentityMetadata: (softwareIdentityId: string) => request<SoftwareIdentityMetadata>(
    `/inventory/software-identities/${encodeURIComponent(softwareIdentityId)}/metadata`
  ),
  saveSoftwareIdentityMetadata: (softwareIdentityId: string, req: SoftwareIdentityMetadataRequest) => request<SoftwareIdentityMetadata>(
    `/inventory/software-identities/${encodeURIComponent(softwareIdentityId)}/metadata`,
    { method: 'PUT', body: JSON.stringify(req) }
  ),
  getVulnRepoSoftwareAssets: (softwareIdentityId: string) => request<VulnRepoSoftwareAssetsDetail>(
    `/vuln-repo/software-assets/${encodeURIComponent(softwareIdentityId)}`
  ),
  syncAssetsFromCmdb: (assets: CmdbAssetRecord[]) => request<CmdbAssetSyncResponse>('/assets/cmdb-sync', {
    method: 'POST',
    body: JSON.stringify({ assets })
  }),
  getServiceNowCmdbConfig: () => request<ServiceNowCmdbConfig>('/connectors/servicenow-cmdb'),
  saveServiceNowCmdbConfig: (payload: ServiceNowCmdbConfigRequest) => request<ServiceNowCmdbConfig>('/connectors/servicenow-cmdb', {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  listVulnerabilitySourceFilterConfigs: () =>
    request<VulnerabilitySourceFilterConfig[]>('/connectors/vulnerability-sources'),
  getVulnerabilitySourceFilterConfig: (sourceSystem: VulnerabilitySourceSystem) =>
    request<VulnerabilitySourceFilterConfig>(`/connectors/vulnerability-sources/${encodeURIComponent(sourceSystem)}`),
  saveVulnerabilitySourceFilterConfig: (
    sourceSystem: VulnerabilitySourceSystem,
    payload: VulnerabilitySourceFilterConfigRequest
  ) => request<VulnerabilitySourceFilterConfig>(`/connectors/vulnerability-sources/${encodeURIComponent(sourceSystem)}`, {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  testServiceNowCmdbConnection: () => request<ServiceNowCmdbConnectionTest>('/connectors/servicenow-cmdb/test', {
    method: 'POST'
  }),
  triggerServiceNowCmdbSync: () => request<SyncTriggerResponse>('/connectors/servicenow-cmdb/sync', {
    method: 'POST'
  }),
  getJiraTicketingConfig: () => request<JiraTicketingConfig>('/connectors/jira-ticketing'),
  saveJiraTicketingConfig: (payload: JiraTicketingConfigRequest) =>
    request<JiraTicketingConfig>('/connectors/jira-ticketing', {
      method: 'PUT',
      body: JSON.stringify(payload)
    }),
  testJiraTicketingConnection: () => request<JiraConnectionTest>('/connectors/jira-ticketing/test', {
    method: 'POST'
  }),
  getTicketingProviderStatus: () => request<TicketingProviderStatus>('/ticketing/status'),
  /**
   * Raises a ticket in whichever system the tenant has active, and names it in the response.
   * Prefer this over createFindingIncident, whose ServiceNow-shaped response cannot say which
   * system actually holds the ticket.
   */
  listFindingTicketAttempts: (findingId: string) =>
    request<FindingTicketAttempt[]>(`/findings/${encodeURIComponent(findingId)}/ticket-attempts`),
  createFindingTicket: (findingId: string, payload: CreateFindingTicketRequest) =>
    request<FindingTicketResponse>(`/findings/${encodeURIComponent(findingId)}/ticket`, {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  getGcpDiscoveryConfig: () => request<GcpDiscoveryConfig>('/connectors/gcp-discovery'),
  saveGcpDiscoveryConfig: (payload: GcpDiscoveryConfigRequest) => request<GcpDiscoveryConfig>('/connectors/gcp-discovery', {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  testGcpDiscoveryConnection: () => request<GcpConnectionTestResponse>('/connectors/gcp-discovery/test', {
    method: 'POST'
  }),
  triggerGcpDiscoverySync: () => request<SyncTriggerResponse>('/connectors/gcp-discovery/sync', {
    method: 'POST'
  }),
  listGcpDiscoveryTargets: () => request<GcpDiscoveryTarget[]>('/connectors/gcp-discovery/targets'),
  createGcpDiscoveryTarget: (payload: GcpDiscoveryTargetRequest) => request<GcpDiscoveryTarget>('/connectors/gcp-discovery/targets', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  updateGcpDiscoveryTarget: (targetId: string, payload: GcpDiscoveryTargetRequest) =>
    request<GcpDiscoveryTarget>(`/connectors/gcp-discovery/targets/${encodeURIComponent(targetId)}`, {
      method: 'PUT',
      body: JSON.stringify(payload)
    }),
  deleteGcpDiscoveryTarget: (targetId: string) => request<void>(`/connectors/gcp-discovery/targets/${encodeURIComponent(targetId)}`, {
    method: 'DELETE'
  }),
  testGcpDiscoveryTarget: (targetId: string) =>
    request<GcpConnectionTestResponse>(`/connectors/gcp-discovery/targets/${encodeURIComponent(targetId)}/test`, {
      method: 'POST'
    }),
  triggerGcpDiscoveryTargetSync: (targetId: string) =>
    request<SyncTriggerResponse>(`/connectors/gcp-discovery/targets/${encodeURIComponent(targetId)}/sync`, {
      method: 'POST'
    }),
  listCloudResources: (filters: CloudResourceFilters = {}) => {
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([key, value]) => {
      if (value !== undefined && value !== null && String(value) !== '') params.set(key, String(value));
    });
    const query = params.toString();
    return request<CloudResourcePage>(`/cloud-resources${query ? `?${query}` : ''}`);
  },
  getSccmCmdbConfig: () => request<SccmCmdbConfig>('/connectors/sccm-cmdb'),
  saveSccmCmdbConfig: (payload: SccmCmdbConfigRequest) => request<SccmCmdbConfig>('/connectors/sccm-cmdb', {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  testSccmCmdbConnection: () => request<SccmConnectionTestResponse>('/connectors/sccm-cmdb/test', {
    method: 'POST'
  }),
  triggerSccmCmdbSync: () => request<SyncTriggerResponse>('/connectors/sccm-cmdb/sync', {
    method: 'POST'
  }),
  getAwsDiscoveryConfig: () => request<AwsDiscoveryConfig>('/connectors/aws-discovery'),
  saveAwsDiscoveryConfig: (payload: AwsDiscoveryConfigRequest) => request<AwsDiscoveryConfig>('/connectors/aws-discovery', {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  testAwsDiscoveryConnection: () => request<AwsConnectionTestResponse>('/connectors/aws-discovery/test', {
    method: 'POST'
  }),
  triggerAwsDiscoverySync: () => request<SyncTriggerResponse>('/connectors/aws-discovery/sync', {
    method: 'POST'
  }),
  listAwsDiscoveryTargets: () => request<AwsDiscoveryTarget[]>('/connectors/aws-discovery/targets'),
  createAwsDiscoveryTarget: (payload: AwsDiscoveryTargetRequest) => request<AwsDiscoveryTarget>('/connectors/aws-discovery/targets', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  updateAwsDiscoveryTarget: (targetId: string, payload: AwsDiscoveryTargetRequest) => request<AwsDiscoveryTarget>(`/connectors/aws-discovery/targets/${encodeURIComponent(targetId)}`, {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  deleteAwsDiscoveryTarget: (targetId: string) => request<void>(`/connectors/aws-discovery/targets/${encodeURIComponent(targetId)}`, {
    method: 'DELETE'
  }),
  testAwsDiscoveryTarget: (targetId: string) => request<AwsConnectionTestResponse>(`/connectors/aws-discovery/targets/${encodeURIComponent(targetId)}/test`, {
    method: 'POST'
  }),
  triggerAwsDiscoveryTargetSync: (targetId: string) => request<SyncTriggerResponse>(`/connectors/aws-discovery/targets/${encodeURIComponent(targetId)}/sync`, {
    method: 'POST'
  }),
  getAzureDiscoveryConfig: () => request<AzureDiscoveryConfig>('/connectors/azure-discovery'),
  saveAzureDiscoveryConfig: (payload: AzureDiscoveryConfigRequest) => request<AzureDiscoveryConfig>('/connectors/azure-discovery', {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  testAzureDiscoveryConnection: () => request<AzureConnectionTestResponse>('/connectors/azure-discovery/test', {
    method: 'POST'
  }),
  triggerAzureDiscoverySync: () => request<SyncTriggerResponse>('/connectors/azure-discovery/sync', {
    method: 'POST'
  }),
  listAzureDiscoveryTargets: () => request<AzureDiscoveryTarget[]>('/connectors/azure-discovery/targets'),
  createAzureDiscoveryTarget: (payload: AzureDiscoveryTargetRequest) => request<AzureDiscoveryTarget>('/connectors/azure-discovery/targets', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  updateAzureDiscoveryTarget: (targetId: string, payload: AzureDiscoveryTargetRequest) => request<AzureDiscoveryTarget>(`/connectors/azure-discovery/targets/${encodeURIComponent(targetId)}`, {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  deleteAzureDiscoveryTarget: (targetId: string) => request<void>(`/connectors/azure-discovery/targets/${encodeURIComponent(targetId)}`, {
    method: 'DELETE'
  }),
  testAzureDiscoveryTarget: (targetId: string) => request<AzureConnectionTestResponse>(`/connectors/azure-discovery/targets/${encodeURIComponent(targetId)}/test`, {
    method: 'POST'
  }),
  triggerAzureDiscoveryTargetSync: (targetId: string) => request<SyncTriggerResponse>(`/connectors/azure-discovery/targets/${encodeURIComponent(targetId)}/sync`, {
    method: 'POST'
  }),
  listGithubSbomSources: () => request<GithubSbomSource[]>('/github-sbom-sources'),
  createGithubSbomSource: (
    payload: {
      name: string;
      owner: string;
      repo: string;
      path?: string;
      assetType?: 'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE';
      assetName?: string;
      assetIdentifier?: string;
      frequency?: 'ONCE' | 'INTERVAL';
      intervalMinutes?: number;
      enabled?: boolean;
      githubToken?: string;
    }
  ) => request<GithubSbomSource>('/github-sbom-sources', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  updateGithubSbomSource: (
    sourceId: string,
    payload: {
      name: string;
      owner: string;
      repo: string;
      path?: string;
      assetType?: 'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE';
      assetName?: string;
      assetIdentifier?: string;
      frequency?: 'ONCE' | 'INTERVAL';
      intervalMinutes?: number;
      enabled?: boolean;
      githubToken?: string;
    }
  ) => request<GithubSbomSource>(`/github-sbom-sources/${sourceId}`, {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  deleteGithubSbomSource: (sourceId: string) => request<void>(`/github-sbom-sources/${sourceId}`, { method: 'DELETE' }),
  runGithubSbomSource: (sourceId: string) => request<SyncTriggerResponse>(`/github-sbom-sources/${sourceId}/run`, { method: 'POST' }),
  queueGithubGhcrRun: (owner: string) => request<SyncTriggerResponse>('/github-sbom-sources/ghcr/run', {
    method: 'POST',
    body: JSON.stringify({ owner })
  }),
  queueGithubRepositoryRun: (
    payload: {
      owner: string;
      repo?: string;
      includeAllRepos?: boolean;
      assetType?: 'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE';
      assetName?: string;
      assetIdentifier?: string;
      path?: string;
    }
  ) => request<SyncTriggerResponse>('/github-sbom-sources/repository/run', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  getRiskPolicy: () => request<RiskPolicy>('/risk-policy'),
  updateRiskPolicy: (policy: Partial<RiskPolicy>) => request<RiskPolicy>('/risk-policy', {
    method: 'POST',
    body: JSON.stringify(policy)
  }),
  executeAutoCloseNow: () => request<{ updated: number }>('/risk-policy/auto-close/execute-now', {
    method: 'POST'
  }),
  recomputeFindingsScores: () => request<{ queued: number }>('/risk-policy/recompute-findings-scores', {
    method: 'POST'
  }),
  // ── Ownership & Directory (ownership MVP plan §8) ─────────────────────────
  getOwnershipCoverage: (consumer: OwnershipCoverageConsumer, segment: { subjectType?: string; findingKind?: string } = {}) => {
    const search = new URLSearchParams({ consumer });
    if (segment.subjectType) search.set('subjectType', segment.subjectType);
    if (segment.findingKind) search.set('findingKind', segment.findingKind);
    return request<OwnershipCoverage>(`/ownership/coverage?${search.toString()}`);
  },
  getOwnershipExceptionsByTeam: () => request<OwnershipExceptionsByTeam>('/ownership/exceptions-by-team'),
  listOwnershipTeams: (params: { q?: string; status?: 'ACTIVE' | 'ARCHIVED'; limit?: number; offset?: number } = {}) => {
    const search = new URLSearchParams();
    if (params.q) search.set('q', params.q);
    if (params.status) search.set('status', params.status);
    search.set('limit', String(params.limit ?? 50));
    search.set('offset', String(params.offset ?? 0));
    return request<OwnershipTeam[]>(`/ownership/teams?${search.toString()}`);
  },
  createOwnershipTeam: (payload: OwnershipTeamRequest) =>
    request<OwnershipTeam>('/ownership/teams', { method: 'POST', body: JSON.stringify(payload) }),
  updateOwnershipTeam: (teamId: string, payload: OwnershipTeamRequest) =>
    request<OwnershipTeam>(`/ownership/teams/${encodeURIComponent(teamId)}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  listOwnershipTeamAliases: (teamId: string) =>
    request<OwnershipTeamAlias[]>(`/ownership/teams/${encodeURIComponent(teamId)}/aliases`),
  addOwnershipTeamAlias: (teamId: string, alias: string, sourceKind: string) =>
    request<OwnershipTeamAlias>(`/ownership/teams/${encodeURIComponent(teamId)}/aliases`, {
      method: 'POST',
      body: JSON.stringify({ alias, sourceKind })
    }),
  removeOwnershipTeamAlias: (teamId: string, aliasId: string) =>
    request<void>(`/ownership/teams/${encodeURIComponent(teamId)}/aliases/${encodeURIComponent(aliasId)}`, { method: 'DELETE' }),
  searchDirectoryPeople: (q: string, limit = 25) =>
    request<DirectoryPerson[]>(`/directory/users?q=${encodeURIComponent(q)}&limit=${limit}`),
  getDirectoryPerson: (personId: string) => request<DirectoryPerson>(`/directory/users/${encodeURIComponent(personId)}`),
  createDirectoryPerson: (payload: DirectoryPersonCreate) =>
    request<DirectoryPerson>('/directory/users', { method: 'POST', body: JSON.stringify(payload) }),
  updateDirectoryPerson: (personId: string, payload: DirectoryPersonUpdate) =>
    request<DirectoryPerson>(`/directory/users/${encodeURIComponent(personId)}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  searchDirectoryGroups: (q: string, limit = 25) =>
    request<DirectoryGroup[]>(`/directory/groups?q=${encodeURIComponent(q)}&limit=${limit}`),
  createDirectoryGroup: (displayName: string) =>
    request<DirectoryGroup>('/directory/groups', { method: 'POST', body: JSON.stringify({ displayName }) }),
  updateDirectoryGroup: (groupId: string, payload: { displayName?: string; status?: 'ACTIVE' | 'INACTIVE'; version: number }) =>
    request<DirectoryGroup>(`/directory/groups/${encodeURIComponent(groupId)}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  listDirectoryGroupMembers: (groupId: string) =>
    request<DirectoryMembership[]>(`/directory/groups/${encodeURIComponent(groupId)}/members`),
  addDirectoryGroupMember: (groupId: string, userId: string) =>
    request<void>(`/directory/groups/${encodeURIComponent(groupId)}/members`, { method: 'POST', body: JSON.stringify({ userId }) }),
  removeDirectoryGroupMember: (groupId: string, userId: string) =>
    request<void>(`/directory/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`, { method: 'DELETE' }),
  downloadDirectoryImportTemplate: async (kind: DirectoryImportKind) => {
    const headers = buildApiHeaders(undefined, false);
    const response = await fetch(`${API_BASE}/directory/imports/templates/${encodeURIComponent(kind.toLowerCase())}`, {
      headers,
      credentials: 'include'
    });
    if (!response.ok) throw await parseApiError(response);
    return { filename: `${kind.toLowerCase()}.csv`, blob: await response.blob() };
  },
  /** Dry run: validates the file and returns a report whose runId is the commit token. Changes nothing. */
  previewDirectoryImport: async (kind: DirectoryImportKind, file: File): Promise<DirectoryImportReport> => {
    const body = new FormData();
    body.set('kind', kind);
    body.set('file', file);
    const response = await fetch(`${API_BASE}/directory/imports/preview`, {
      method: 'POST',
      body,
      headers: buildApiHeaders(undefined, false),
      credentials: 'include'
    });
    if (!response.ok) throw await parseApiError(response);
    return response.json() as Promise<DirectoryImportReport>;
  },
  /** Commits a previewed file; the server rejects it unless the same file, tenant and importer previewed it recently. */
  commitDirectoryImport: async (previewToken: string, file: File): Promise<DirectoryImportReport> => {
    const body = new FormData();
    body.set('file', file);
    const response = await fetch(`${API_BASE}/directory/imports/${encodeURIComponent(previewToken)}/commit`, {
      method: 'POST',
      body,
      headers: buildApiHeaders(undefined, false),
      credentials: 'include'
    });
    if (!response.ok) throw await parseApiError(response);
    return response.json() as Promise<DirectoryImportReport>;
  },
  listOwnershipReviewItems: (params: { state?: 'OPEN' | 'RESOLVED' | 'DISMISSED'; type?: string; limit?: number; offset?: number } = {}) => {
    const search = new URLSearchParams({ state: params.state ?? 'OPEN', limit: String(params.limit ?? 50), offset: String(params.offset ?? 0) });
    if (params.type) search.set('type', params.type);
    return request<OwnershipReviewItem[]>(`/ownership/review-items?${search.toString()}`);
  },
  closeOwnershipReviewItem: (itemId: string, state: 'RESOLVED' | 'DISMISSED', note?: string) =>
    request<void>(`/ownership/review-items/${encodeURIComponent(itemId)}`, { method: 'PATCH', body: JSON.stringify({ state, note }) }),
  listIdentitySources: () => request<IdentitySource[]>('/ownership/identity-sources'),
  createIdentitySource: (payload: IdentitySourceRequest) =>
    request<IdentitySource>('/ownership/identity-sources', { method: 'POST', body: JSON.stringify(payload) }),
  updateIdentitySource: (sourceId: string, payload: IdentitySourceRequest) =>
    request<IdentitySource>(`/ownership/identity-sources/${encodeURIComponent(sourceId)}`, { method: 'PUT', body: JSON.stringify(payload) }),
  testIdentitySource: (sourceId: string) =>
    request<IdentitySourceConnectionTest>(`/ownership/identity-sources/${encodeURIComponent(sourceId)}/test`, { method: 'POST' }),
  /** Samples hold full names and emails; the response is no-store and must stay in component state only. */
  previewIdentitySource: (sourceId: string) =>
    request<IdentitySourcePreview>(`/ownership/identity-sources/${encodeURIComponent(sourceId)}/preview`, { method: 'POST' }),
  enableIdentitySource: (sourceId: string, previewToken: string) =>
    request<IdentitySource>(`/ownership/identity-sources/${encodeURIComponent(sourceId)}/enable`, {
      method: 'POST',
      body: JSON.stringify({ previewToken })
    }),
  syncIdentitySource: (sourceId: string, complete: boolean) =>
    request<IdentitySourceSyncRequest>(`/ownership/identity-sources/${encodeURIComponent(sourceId)}/sync`, {
      method: 'POST',
      body: JSON.stringify({ complete })
    }),
  pauseIdentitySource: (sourceId: string, reason?: string) =>
    request<IdentitySource>(`/ownership/identity-sources/${encodeURIComponent(sourceId)}/pause`, {
      method: 'POST',
      body: JSON.stringify({ reason })
    }),
  resumeIdentitySource: (sourceId: string) =>
    request<IdentitySource>(`/ownership/identity-sources/${encodeURIComponent(sourceId)}/resume`, { method: 'POST' }),
  disableIdentitySource: (sourceId: string) =>
    request<IdentitySource>(`/ownership/identity-sources/${encodeURIComponent(sourceId)}/disable`, { method: 'POST' }),
  getAwsOrganizationsRole: () => request<AwsOrganizationsRole>('/ownership/cloud-sources/aws/organizations-role'),
  /** The external ID is write-only: send it to set or replace it; it is never returned. */
  saveAwsOrganizationsRole: (payload: { roleArn: string; externalId?: string | null }) =>
    request<AwsOrganizationsRole>('/ownership/cloud-sources/aws/organizations-role', { method: 'PUT', body: JSON.stringify(payload) }),
  testAwsOrganizationsRole: (accountId?: string) =>
    request<AwsOrganizationsRoleTest>('/ownership/cloud-sources/aws/organizations-role/test', { method: 'POST', body: JSON.stringify({ accountId }) }),
  listCloudOwnershipSources: () => request<CloudOwnershipSource[]>('/ownership/cloud-sources'),
  updateCloudOwnershipSettings: (provider: CloudOwnershipSource['provider'], payload: CloudOwnershipSettingsRequest) =>
    request<CloudOwnershipSource>(`/ownership/cloud-sources/${provider.toLowerCase()}/settings`, { method: 'PUT', body: JSON.stringify(payload) }),
  pauseCloudOwnershipSource: (provider: CloudOwnershipSource['provider'], reason?: string) =>
    request<CloudOwnershipSource>(`/ownership/cloud-sources/${provider.toLowerCase()}/pause`, { method: 'POST', body: JSON.stringify({ reason }) }),
  resumeCloudOwnershipSource: (provider: CloudOwnershipSource['provider']) =>
    request<CloudOwnershipSource>(`/ownership/cloud-sources/${provider.toLowerCase()}/resume`, { method: 'POST' }),
  listGroupMappingGroups: (q: string, limit = 50) =>
    request<ExternalGroupRow[]>(`/ownership/group-mappings/groups?q=${encodeURIComponent(q)}&limit=${limit}`),
  previewGroupMapping: (externalGroupId: string, teamId: string | null) =>
    request<GroupMappingImpact>('/ownership/group-mappings/preview', { method: 'POST', body: JSON.stringify({ externalGroupId, teamId }) }),
  activateGroupMapping: (payload: { externalGroupId: string; teamId: string; reason?: string; previewToken: string; confirmLarge: boolean }) =>
    request<GroupMappingChange>('/ownership/group-mappings', { method: 'POST', body: JSON.stringify(payload) }),
  retireGroupMapping: (mappingId: string, payload: { reason?: string; previewToken: string; confirmLarge: boolean }) =>
    request<GroupMappingChange>(`/ownership/group-mappings/${encodeURIComponent(mappingId)}/retire`, { method: 'POST', body: JSON.stringify(payload) }),
  dismissGroupMapping: (mappingId: string) =>
    request<GroupTeamMapping>(`/ownership/group-mappings/${encodeURIComponent(mappingId)}/dismiss`, { method: 'POST' }),
  getOwnershipEncryption: () => request<OwnershipEncryptionStatus>('/ownership/encryption'),
  provisionOwnershipEncryption: () => request<OwnershipEncryptionStatus>('/ownership/encryption/provision', { method: 'POST' }),
  listCampaigns: (status?: CampaignStatus) =>
    request<CampaignSummary[]>(status ? `/campaigns?status=${encodeURIComponent(status)}` : '/campaigns'),
  getCampaign: (campaignId: string) =>
    request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}`),
  generateCampaignAiInsights: (campaignId: string) =>
    request<CampaignAiResponse>(`/campaigns/${encodeURIComponent(campaignId)}/ai-insights`, {
      method: 'POST',
    }),
  generateCampaignAiAdvisories: (campaignId: string) =>
    request<CampaignAiResponse>(`/campaigns/${encodeURIComponent(campaignId)}/ai-advisories`, {
      method: 'POST',
    }),
  createCampaign: (payload: CampaignCreateRequest) =>
    request<CampaignDetail>('/campaigns', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateCampaignStatus: (campaignId: string, status: CampaignStatus, note?: string) =>
    request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}/status`, {
      method: 'POST',
      body: JSON.stringify({ status, note }),
    }),
  addCampaignNote: (campaignId: string, body: string) =>
    request<CampaignNote>(`/campaigns/${encodeURIComponent(campaignId)}/notes`, {
      method: 'POST',
      body: JSON.stringify({ body }),
    }),
  addCampaignException: (campaignId: string, payload: CampaignExceptionRequest) =>
    request<CampaignException>(`/campaigns/${encodeURIComponent(campaignId)}/exceptions`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateCampaignExceptionStatus: (campaignId: string, exceptionId: string, status: CampaignExceptionStatus) =>
    request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}/exceptions/${encodeURIComponent(exceptionId)}/status`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    }),
  updateCampaignNotifyGroup: (campaignId: string, notifyGroupId: string, payload: CampaignNotifyGroupRequest) =>
    request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}/notify-groups/${encodeURIComponent(notifyGroupId)}`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateCampaignWatchlistEntry: (campaignId: string, watchlistEntryId: string, payload: CampaignWatchlistEntryUpdateRequest) =>
    request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}/watchlist/${encodeURIComponent(watchlistEntryId)}`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getAiSecuritySummary: () => request<AiSecuritySummary>('/ai-security/summary'),
  listAiGridSystems: () => request<AiGridSystem[]>('/ai-systems'),
  getAiGridCoverage: () => request<AiGridCoverage>('/ai-coverage'),
  getAiGridCoverageDimensions: () => request<AiGridCoverageDimension[]>('/ai-coverage/dimensions'),
  getAiFrameworkCoverage: (framework: string, version: string, coverageEpochId?: string) => {
    const params = new URLSearchParams({ framework, version });
    if (coverageEpochId) params.set('coverageEpochId', coverageEpochId);
    return request<AiFrameworkCoverage>(`/ai-framework-coverage?${params.toString()}`);
  },
  getAiFrameworks: () => request<AiFrameworkDefinition[]>('/ai-frameworks'),
  getAiRuntimeTelemetryReadiness: () =>
    request<AiRuntimeTelemetryReadiness>('/ai-runtime-telemetry-readiness'),
  getLatestAiGridAssessmentStates: () =>
    request<AiGridPolicyAssessmentStateSummary[]>('/ai-assessment-states/latest'),
  listAiGridPolicies: () => request<AiGridPolicy[]>('/ai-policies'),
  listPlatformAiGridPolicies: async (filters?: { releaseFamily?: string; lifecycle?: string }) => {
    const params = new URLSearchParams();
    if (filters?.releaseFamily) params.set('releaseFamily', filters.releaseFamily);
    if (filters?.lifecycle) params.set('lifecycle', filters.lifecycle);
    const query = params.size > 0 ? `?${params.toString()}` : '';
    const response = await request<AiGridPolicyDistribution[]>(`/platform/ai-grid/policies${query}`);
    if (!Array.isArray(response)) {
      throw new Error('The governed policy catalog returned an invalid response.');
    }
    return response;
  },
  getPlatformAiGridPolicyDetail: (policyId: string, version: string) => request<AiGridPlatformPolicyDetail>(
    `/platform/ai-grid/policies/${encodeURIComponent(policyId)}/versions/${encodeURIComponent(version)}`,
  ),
  updatePlatformAiGridPolicyDistribution: (
    policyId: string,
    payload: Pick<AiGridPolicyDistribution, 'available' | 'defaultSelection' | 'rolloutStage' | 'pinnedVersion'> & { canaryTenantIds: string[] },
  ) => request<AiGridPolicyDistribution>(`/platform/ai-grid/policies/${encodeURIComponent(policyId)}/distribution`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  }),
  getPlatformAiGridShippingStatus: () => request<AiGridShippingStatus>('/platform/ai-grid/policies/shipping-status'),
  listPlatformAiGridPolicyRollouts: () => request<AiGridPolicyRollout[]>('/platform/ai-grid/policy-rollouts'),
  retryPlatformAiGridPolicyRollout: (rolloutId: string) => request<void>(
    `/platform/ai-grid/policy-rollouts/${encodeURIComponent(rolloutId)}/retry`, { method: 'POST' },
  ),
  getPlatformAiGridPolicyReleaseReadiness: (policyId: string) => request<AiGridPolicyReleaseReadiness>(
    `/platform/ai-grid/validation/policies/${encodeURIComponent(policyId)}/release-readiness`,
  ),
  approvePlatformAiGridPolicy: (policyId: string, tenantTestNote?: string, version?: string) => request<{ approved: boolean; reason?: string }>(`/platform/ai-grid/validation/policies/${encodeURIComponent(policyId)}/approve`, { method: 'POST', body: JSON.stringify({ tenantTestNote: tenantTestNote ?? '', ...(version ? { version } : {}) }) }),
  deployPlatformAiGridPolicyToDev: (policyId: string, targetTenantIds: string[], testNote: string) => request(`/platform/ai-grid/validation/policies/${encodeURIComponent(policyId)}/dev-deploy`, { method: 'POST', body: JSON.stringify({ targetTenantIds, testNote }) }),
  publishPlatformAiGridPolicy: (policyId: string, targetTenantIds: string[], publishAll = false) => request(`/platform/ai-grid/validation/policies/${encodeURIComponent(policyId)}/publish`, { method: 'POST', body: JSON.stringify({ targetTenantIds, publishAll }) }),
  deprecatePlatformAiGridPolicy: (policyId: string, reason: string, successorPolicyId?: string) => request(`/platform/ai-grid/validation/policies/${encodeURIComponent(policyId)}/deprecate`, { method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() }, body: JSON.stringify({ reason, successorPolicyId }) }),
  revokePlatformAiGridReleaseBinding: (bindingId: string, reason: string) => request<void>(`/platform/ai-grid/validation/release-bindings/${encodeURIComponent(bindingId)}/revoke`, { method: 'POST', body: JSON.stringify({ reason }) }),
  getPlatformAiGridPhase1CertificationReadiness: () => request<AiGridPhase1CertificationReadiness>(
    '/platform/ai-grid/validation/releases/phase-1/certification-readiness',
  ),
  getPlatformAiGridPhase1PreviewStatus: () => request<AiGridPhase1PreviewStatus>('/platform/ai-grid/releases/phase-1/preview'),
  getPlatformAiGridPhase1PreviewProfile: () => request<AiGridPhase1PreviewCertificationProfile>('/platform/ai-grid/releases/phase-1/preview/profile'),
  recordPlatformAiGridPhase1PreviewGate: (gateKey: string, payload: { status: 'PASSED' | 'FAILED'; evidenceReference: string; results?: Record<string, unknown> }) =>
    request<AiGridPhase1PreviewStatus>(`/platform/ai-grid/releases/phase-1/preview/gates/${encodeURIComponent(gateKey)}`, { method: 'POST', body: JSON.stringify(payload) }),
  promotePlatformAiGridPhase1Internal: (tenantId: string) =>
    request<AiGridPhase1PreviewStatus>('/platform/ai-grid/releases/phase-1/preview/promote-internal', { method: 'POST', body: JSON.stringify({ tenantId }) }),
  setPlatformAiGridPhase1PreviewCohort: (tenantIds: string[]) =>
    request<AiGridPhase1PreviewStatus>('/platform/ai-grid/releases/phase-1/preview/cohort', { method: 'POST', body: JSON.stringify({ tenantIds }) }),
  pausePlatformAiGridPhase1Preview: () => request<AiGridPhase1PreviewStatus>('/platform/ai-grid/releases/phase-1/preview/pause', { method: 'POST' }),
  resumePlatformAiGridPhase1Preview: () => request<AiGridPhase1PreviewStatus>('/platform/ai-grid/releases/phase-1/preview/resume', { method: 'POST' }),
  bootstrapPlatformAiGridPhase1CertificationCorpus: (payload: { engineeringOwner: string; securityReviewer: string; reviewDueAt: string }) =>
    request<AiGridPhase1CorpusBootstrap>('/platform/ai-grid/validation/releases/phase-1/certification-corpus/bootstrap', {
      method: 'POST', body: JSON.stringify(payload),
    }),
  getPlatformAiGridPhase1CorpusReadiness: () => request<AiGridPhase1CorpusReadiness>(
    '/platform/ai-grid/validation/releases/phase-1/certification-corpus/readiness',
  ),
  certifyPlatformAiGridPhase1Corpus: () => request<AiGridPhase1CorpusCertification>(
    '/platform/ai-grid/validation/releases/phase-1/certification-corpus/certify', { method: 'POST' },
  ),
  updateAiGridPolicySelection: (policyId: string, selection: AiGridPolicySelection, reason?: string) =>
    request<AiGridPolicy[]>(`/ai-policies/${encodeURIComponent(policyId)}/selection`, {
      method: 'PUT',
      body: JSON.stringify({ selection, reason }),
    }),
  enableAllDistributedAiGridPolicies: (reason: string) =>
    request<AiGridBulkPolicySelectionResult>('/ai-policies/enable-all', {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  getAiGridRunMetrics: (runId: string) => request<AiGridRunMetrics>(
    `/ai-assessment-runs/${encodeURIComponent(runId)}/metrics`,
  ),
  getAiAssessmentStatus: (runId: string) => request<AiAssessmentProcessing>(
    `/ai-assessments/${encodeURIComponent(runId)}/status`,
  ),
  executeAiGridPolicies: (policyIds: string[]) => request<AiGridPolicyExecutionResult>('/ai-assessments/execute', {
    method: 'POST',
    body: JSON.stringify({ policyIds }),
  }),
  listAiGridExposures: (cursor?: string, limit = 50) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (cursor) params.set('cursor', cursor);
    return request<AiGridExposurePage>(`/ai-exposures?${params.toString()}`);
  },
  getAiExposureIntelligenceOverview: () => request<AiExposureIntelligenceOverview>('/ai-overview'),
  listAiExposurePriorities: () => request<AiExposurePriority[]>('/ai-exposure-priorities'),
  listAiHealthProblems: () => request<AiHealthProblem[]>('/ai-health-problems'),
  listAiActionQueue: () => request<AiActionQueueItem[]>('/ai-action-queue'),
  getAiAssetPosture: (artifactId: string) => request<AiAssetPosture>(
    `/ai-assets/${encodeURIComponent(artifactId)}/posture`,
  ),
  getAiGridExposure: (exposureId: string) => request<AiGridExposureDetail>(
    `/ai-exposures/${encodeURIComponent(exposureId)}`,
  ),
  dispositionAiGridExposure: (exposureId: string, disposition: string, reason: string) => request<void>(
    `/ai-exposures/${encodeURIComponent(exposureId)}/disposition`, {
      method: 'POST', body: JSON.stringify({ disposition, reason }),
    },
  ),
  listAiSecurityArtifacts: (
    artifactType?: string,
    page = 0,
    size = 50,
    provider?: AiProvider,
    subscription?: string,
    nativeKind?: string,
    severity?: string,
  ) => {
    const params = new URLSearchParams({ page: String(page), size: String(size) });
    if (artifactType) params.set('artifactType', artifactType);
    if (provider) params.set('provider', provider);
    if (subscription) params.set('subscription', subscription);
    if (nativeKind) params.set('nativeKind', nativeKind);
    if (severity) params.set('severity', severity);
    return request<AiSecurityPage<AiSecurityArtifact>>(`/ai-security/artifacts?${params.toString()}`);
  },
  listAiAgentVersions: (agentId: string, page = 0, size = 50) =>
    request<AiSecurityPage<{ id: string; name: string; nativeKind: string; definitionVersion: boolean; servedVersion: boolean; lastObservedAt: string }>>(
      `/ai-security/artifacts/${encodeURIComponent(agentId)}/versions?page=${page}&size=${size}`),
  listAiArtifactSummaries: (
    artifactType?: string,
    page = 0,
    size = 50,
    provider?: AiProvider,
    subscription?: string,
    nativeKind?: string,
    severity?: string,
    excludeNativeKinds?: string,
    excludeArtifactTypes?: string,
    inventoryView?: 'AGENTS' | 'OTHERS',
    search?: string,
    ownerTeamId?: string,
    ownershipStatus?: string,
  ) => {
    const params = new URLSearchParams({ page: String(page), size: String(size) });
    if (artifactType) params.set('artifactType', artifactType);
    if (provider) params.set('provider', provider);
    if (subscription) params.set('subscription', subscription);
    if (nativeKind) params.set('nativeKind', nativeKind);
    if (severity) params.set('severity', severity);
    if (excludeNativeKinds) params.set('excludeNativeKinds', excludeNativeKinds);
    if (excludeArtifactTypes) params.set('excludeArtifactTypes', excludeArtifactTypes);
    if (inventoryView) params.set('inventoryView', inventoryView);
    if (search) params.set('search', search);
    if (ownerTeamId) params.set('ownerTeamId', ownerTeamId);
    if (ownershipStatus) params.set('ownershipStatus', ownershipStatus);
    return request<AiSecurityPage<AiArtifactSummary>>(`/ai-security/artifact-summaries?${params.toString()}`);
  },
  listAiKnowledgeDataInventory: (
    page = 0, size = 50, provider?: AiProvider, kind?: string,
    sourceType?: string, sensitivity?: string, publicContentAccess?: string, active?: boolean,
    ownerTeamId?: string, ownershipStatus?: string,
  ) => {
    const params = new URLSearchParams({ page: String(page), size: String(size) });
    if (provider) params.set('provider', provider);
    if (kind) params.set('kind', kind);
    if (sourceType) params.set('sourceType', sourceType);
    if (sensitivity) params.set('sensitivity', sensitivity);
    if (publicContentAccess) params.set('publicContentAccess', publicContentAccess);
    if (active !== undefined) params.set('active', String(active));
    if (ownerTeamId) params.set('ownerTeamId', ownerTeamId);
    if (ownershipStatus) params.set('ownershipStatus', ownershipStatus);
    return request<AiSecurityPage<AiSecurityArtifact>>(`/ai-security/inventory/knowledge-data?${params.toString()}`);
  },
  listAiMcpInventory: (
    page = 0, size = 50, provider?: AiProvider, role?: string,
    authenticationType?: string, endpointExposure?: string, synchronizationStatus?: string, active?: boolean,
    ownerTeamId?: string, ownershipStatus?: string,
  ) => {
    const params = new URLSearchParams({ page: String(page), size: String(size) });
    if (provider) params.set('provider', provider);
    if (role) params.set('role', role);
    if (authenticationType) params.set('authenticationType', authenticationType);
    if (endpointExposure) params.set('endpointExposure', endpointExposure);
    if (synchronizationStatus) params.set('synchronizationStatus', synchronizationStatus);
    if (active !== undefined) params.set('active', String(active));
    if (ownerTeamId) params.set('ownerTeamId', ownerTeamId);
    if (ownershipStatus) params.set('ownershipStatus', ownershipStatus);
    return request<AiSecurityPage<AiSecurityArtifact>>(`/ai-security/inventory/mcp?${params.toString()}`);
  },
  getAiBaselines: (artifactId: string) =>
    request<AiBaseline[]>(`/ai-security/artifacts/${encodeURIComponent(artifactId)}/digest-baselines`),
  getAiBaselineObservations: (artifactId: string) =>
    request<AiBaselineObservation[]>(`/ai-security/artifacts/${encodeURIComponent(artifactId)}/digest-baselines/observations`),
  getAiBaselineHistory: (artifactId: string) =>
    request<AiBaselineHistory[]>(`/ai-security/artifacts/${encodeURIComponent(artifactId)}/digest-baselines/history`),
  approveAiBaselineObservation: (artifactId: string, observation: AiBaselineObservation, reapproval: boolean) =>
    request<AiBaseline>(`/ai-security/artifacts/${encodeURIComponent(artifactId)}/digest-baselines/approve-observation?reapproval=${reapproval}`, {
      method: 'POST', body: JSON.stringify({ digestKind: observation.digestKind, sourceRunId: observation.sourceRunId, observedAt: observation.observedAt }),
    }),
  revokeAiBaseline: (artifactId: string, digestKind: string) =>
    request<AiBaseline>(`/ai-security/artifacts/${encodeURIComponent(artifactId)}/digest-baselines/revoke?digestKind=${encodeURIComponent(digestKind)}`, { method: 'POST' }),
  getAiSecurityArtifact: (artifactId: string) =>
    request<AiSecurityArtifact>(`/ai-security/artifacts/${encodeURIComponent(artifactId)}`),
  getAiActivityEvidence: (artifactId: string) =>
    request<AiActivityEvidence[]>(`/ai-security/artifacts/${encodeURIComponent(artifactId)}/activity-evidence`),
  getAiSecurityGraph: (rootArtifactId?: string, depth?: number, runtime?: { from?: string; to?: string }) => {
    const params = new URLSearchParams();
    if (rootArtifactId) params.set('rootArtifactId', rootArtifactId);
    if (depth) params.set('depth', String(depth));
    if (runtime) {
      params.set('includeRuntime', 'true');
      if (runtime.from) params.set('runtimeFrom', runtime.from);
      if (runtime.to) params.set('runtimeTo', runtime.to);
    }
    const suffix = params.toString() ? `?${params.toString()}` : '';
    return request<AiSecurityGraph>(`/ai-security/graph${suffix}`);
  },
  listAiSecurityFindings: (
    policyId?: string,
    status?: string,
    page = 0,
    size = 50,
    provider?: AiProvider,
    subscription?: string,
    severity?: string,
    nativeKind?: string,
  ) => {
    const params = new URLSearchParams({ page: String(page), size: String(size) });
    if (policyId) params.set('policyId', policyId);
    if (status) params.set('status', status);
    if (provider) params.set('provider', provider);
    if (subscription) params.set('subscription', subscription);
    if (severity) params.set('severity', severity);
    if (nativeKind) params.set('nativeKind', nativeKind);
    return request<AiSecurityPage<AiSecurityFinding>>(`/ai-security/findings?${params.toString()}`);
  },
  getAiSeverityGrid: () => request<AiSeverityGrid>('/ai-security/severity-grid'),
  getAiTopRiskArtifacts: (limit = 5) =>
    request<AiTopRiskArtifact[]>(`/ai-security/top-risk-artifacts?limit=${limit}`),
  getAiSecurityFinding: (findingId: string) =>
    request<AiSecurityFinding>(`/ai-security/findings/${encodeURIComponent(findingId)}`),
  updateFindingWorkflow: (findingId: string, payload: Record<string, unknown>) =>
    request(`/findings/${encodeURIComponent(findingId)}/workflow`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  /** Closes an open malicious-package finding whose package is gone, once the owner confirms rotation and a persistence check. */
  getFindingOwnerNotifications: (findingId: string) =>
    request<FindingOwnerNotification[]>(`/findings/${encodeURIComponent(findingId)}/owner-notifications`),
  attestMaliciousRemoval: (findingId: string, payload: { credentialsRotated: boolean; persistenceChecked: boolean; note?: string }) =>
    request<Finding>(`/findings/${encodeURIComponent(findingId)}/malicious-removal-attestation`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  createFindingIncident: (findingId: string, payload: CreateServiceNowIncidentRequest) =>
    request<ServiceNowIncidentResponse>(`/findings/${encodeURIComponent(findingId)}/servicenow-incident`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  reviewAiSecurityFinding: (
    findingId: string,
    disposition: 'CONFIRMED' | 'FALSE_POSITIVE' | 'NEEDS_INVESTIGATION',
    reason?: string,
  ) => request<AiSecurityFinding>(`/ai-security/findings/${encodeURIComponent(findingId)}/review`, {
    method: 'PUT',
    body: JSON.stringify({ disposition, reason }),
  }),
  getAiGridPolicyDetail: (policyId: string) =>
    request<AiSecurityPolicy>(`/ai-policies/${encodeURIComponent(policyId)}`),
  listAiGridPolicyDetails: async () => {
    const summaries = await request<AiGridPolicy[]>('/ai-policies');
    return Promise.all(summaries.map((policy) =>
      request<AiSecurityPolicy>(`/ai-policies/${encodeURIComponent(policy.policyId)}`)));
  },
  getAiGridPolicyConfiguration: (policyId: string) =>
    request<PolicyConfiguration>(`/ai-policies/${encodeURIComponent(policyId)}/configuration`),
  updateAiGridPolicyScope: (
    policyId: string,
    mode: PolicyScopeMode,
    conditionLogic: 'AND' | 'OR',
    conditions: PolicyScopeCondition[],
  ) => request<PolicyConfiguration>(`/ai-policies/${encodeURIComponent(policyId)}/scope`, {
    method: 'PUT',
    body: JSON.stringify({ mode, conditionLogic, conditions }),
  }),
  addAiGridPolicyException: (
    policyId: string,
    artifactId: string,
    override: PolicyExceptionOverride,
    reason?: string,
  ) => request<PolicyConfiguration>(`/ai-policies/${encodeURIComponent(policyId)}/exceptions`, {
    method: 'POST',
      body: JSON.stringify({ artifactId, override, reason }),
  }),
  addAiGridPolicyExceptionRule: (
    policyId: string,
    conditionLogic: 'AND' | 'OR',
    conditions: PolicyScopeCondition[],
    override: PolicyExceptionOverride,
    reason?: string,
  ) => request<PolicyConfiguration>(`/ai-policies/${encodeURIComponent(policyId)}/exception-rules`, {
    method: 'POST',
    body: JSON.stringify({ conditionLogic, conditions, override, reason }),
  }),
  removeAiGridPolicyException: (policyId: string, artifactId: string) =>
    request<PolicyConfiguration>(
      `/ai-policies/${encodeURIComponent(policyId)}/exceptions/${encodeURIComponent(artifactId)}`,
      { method: 'DELETE' },
    ),
  updateAiGridPolicyParameters: (policyId: string, parameters: Record<string, string>) =>
    request<PolicyConfiguration>(`/ai-policies/${encodeURIComponent(policyId)}/parameters`, {
      method: 'PUT',
      body: JSON.stringify({ parameters }),
    }),
  explainAiGridPolicy: (policyId: string) =>
    request<PolicyAssistExplanation>(`/ai-policies/${encodeURIComponent(policyId)}/assist/explain`),
  listAiSecurityRuns: (provider?: AiProvider) =>
    request<AiSecurityRun[]>(`/ai-security/runs${provider ? `?provider=${provider}` : ''}`),
  listAiAgentExecutions: (filters: { agentId?: string; agentVersionId?: string; status?: string; source?: string; from?: string; to?: string; page?: number; size?: number } = {}) => {
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([key, value]) => { if (value !== undefined && value !== '') params.set(key, String(value)); });
    return request<AiAgentExecutionPage>(`/ai-security/executions?${params.toString()}`);
  },
  getAiAgentExecutionTimeline: (executionId: string) =>
    request<AiAgentExecutionEvent[]>(`/ai-security/executions/${encodeURIComponent(executionId)}/timeline`),
  listCopilotStudioConnectors: () => request<CopilotStudioConnector[]>('/connectors/ai-security/copilot-studio'),
  saveCopilotStudioConnector: (payload: { organizationUrl: string; credentialProfileId: string; discoveryEnabled: boolean; executionEnabled: boolean; killSwitch: boolean; scheduleCron?: string; allowedDataverseHosts?: string[] }) =>
    request<CopilotStudioConnector>('/connectors/ai-security/copilot-studio', { method: 'PUT', body: JSON.stringify(payload) }),
  testCopilotStudioConnector: (connectorId: string) => request<{ bots: { ready: boolean; status: number; state: string }; components: { ready: boolean; status: number; state: string }; executions: { ready: boolean; status: number; state: string } }>(`/connectors/ai-security/copilot-studio/${encodeURIComponent(connectorId)}/test`, { method: 'POST' }),
  runCopilotStudioDiscovery: (connectorId: string) => request<IngestionJobAccepted>(`/connectors/ai-security/copilot-studio/${encodeURIComponent(connectorId)}/run`, { method: 'POST' }),
  runCopilotStudioRuntime: (connectorId: string) => request<{ accepted: number; duplicates: number; windowStart: string }>(`/connectors/ai-security/copilot-studio/${encodeURIComponent(connectorId)}/runtime-run`, { method: 'POST' }),
  listAiSecurityConnectorFeatureFlags: () => request<AiSecurityConnectorFeatureFlag[]>('/connectors/ai-security/feature-flags'),
  updateAiSecurityConnectorFeatureFlag: (featureKey: string, payload: { enabled: boolean; killSwitch: boolean }) =>
    request<AiSecurityConnectorFeatureFlag>(`/connectors/ai-security/feature-flags/${encodeURIComponent(featureKey)}`, { method: 'PUT', body: JSON.stringify(payload) }),
  listAiSecurityRunScopes: (runId: string) =>
    request<AiSecurityScope[]>(`/ai-security/runs/${encodeURIComponent(runId)}/scopes`),
  getAiSecurityConnector: () => request<AiSecurityConnectorConfig | null>('/connectors/ai-security/aws'),
  saveAiSecurityConnector: (payload: {
    accountId: string;
    roleArn?: string;
    externalId?: string;
    regions: string[];
    enabled: boolean;
  }) => request<AiSecurityConnectorConfig>('/connectors/ai-security/aws', {
    method: 'PUT',
    body: JSON.stringify(payload),
  }),
  testAiSecurityConnector: () =>
    request<AiSecurityConnectionTest>('/connectors/ai-security/aws/test', { method: 'POST' }),
  getAiSecurityAwsRequirements: () =>
    request<AiSecurityAwsRequirements>('/connectors/ai-security/aws/requirements'),
  runAiSecurityAwsPreflight: () =>
    request<AiSecurityAwsPreflight>('/connectors/ai-security/aws/preflight', { method: 'POST' }),
  runAiSecurityConnector: () =>
    request<{ jobId: string; status: string; message: string }>('/connectors/ai-security/aws/run', { method: 'POST' }),
  listAiSecurityAzureConnectors: () =>
    request<AiSecurityAzureConnector[]>('/connectors/ai-security/azure'),
  getAiSecurityAzureRequirements: () =>
    request<AiSecurityAzureRequirements>('/connectors/ai-security/azure/requirements'),
  saveAiSecurityAzureConnector: (payload: {
    credentialProfileId: string;
    targetId: string;
    resourceFamilies?: string[];
    enabled: boolean;
  }) => request<AiSecurityAzureConnector>('/connectors/ai-security/azure', {
    method: 'PUT',
    body: JSON.stringify(payload),
  }),
  testAiSecurityAzureConnector: (connectorId: string) =>
    request<AiSecurityAzureConnectionTest>(
      `/connectors/ai-security/azure/${encodeURIComponent(connectorId)}/test`,
      { method: 'POST' },
    ),
  getAiSecurityAzureFoundryConfig: () =>
    request<AiSecurityAzureFoundryConfig>('/connectors/ai-security/azure-foundry'),
  saveAiSecurityAzureFoundryConfig: (payload: {
    foundryEndpointUrl?: string;
    azureTenantId: string;
    clientId: string;
    clientSecret?: string;
    subscriptionIds: string;
    region?: string;
  }) => request<AiSecurityAzureFoundryConfig>('/connectors/ai-security/azure-foundry', {
    method: 'PUT',
    body: JSON.stringify(payload),
  }),
  testAiSecurityAzureFoundryConfig: () =>
    request<AiSecurityAzureConnectionTest>('/connectors/ai-security/azure-foundry/test', { method: 'POST' }),
  runAiSecurityAzureFoundryConfig: () =>
    request<{ jobId: string; status: string; message: string }>(
      '/connectors/ai-security/azure-foundry/run',
      { method: 'POST' },
    ),
  runAiSecurityAzureConnector: (connectorId: string) =>
    request<{ jobId: string; status: string; message: string }>(
      `/connectors/ai-security/azure/${encodeURIComponent(connectorId)}/run`,
      { method: 'POST' },
    ),
  runAiSecurityAzureTarget: (targetId: string) =>
    request<{ jobId: string; status: string; message: string }>(
      `/connectors/ai-security/azure/targets/${encodeURIComponent(targetId)}/run`,
      { method: 'POST' },
    ),
  listAiSecurityAzureCredentials: () =>
    request<AiSecurityAzureCredentialProfile[]>('/connectors/ai-security/azure/credentials'),
  createAiSecurityAzureCredential: (payload: {
    name: string;
    azureTenantId: string;
    clientId?: string;
    clientSecret?: string;
    expiresAt?: string;
  }) => request<AiSecurityAzureCredentialProfile>('/connectors/ai-security/azure/credentials', {
    method: 'POST',
    body: JSON.stringify(payload),
  }),
  testAiSecurityAzureCredential: (profileId: string, subscriptionId: string) =>
    request<{ success: boolean; code: string | null; message: string; retryable: boolean }>(
      `/connectors/ai-security/azure/credentials/${encodeURIComponent(profileId)}/test?subscriptionId=${encodeURIComponent(subscriptionId)}`,
      { method: 'POST' },
    ),
  rotateAiSecurityAzureCredential: (
    profileId: string,
    payload: { clientSecret: string; expiresAt: string; subscriptionId: string },
  ) => request<AiSecurityAzureCredentialProfile>(
    `/connectors/ai-security/azure/credentials/${encodeURIComponent(profileId)}/rotate`,
    { method: 'POST', body: JSON.stringify(payload) },
  ),
  revokeAiSecurityAzureCredential: (profileId: string) =>
    request<void>(`/connectors/ai-security/azure/credentials/${encodeURIComponent(profileId)}`, {
      method: 'DELETE',
    }),
  listSuppressionRules: () => request<SuppressionRule[]>('/suppression-rules'),
  createSuppressionRule: (payload: SuppressionRuleRequest) => request<SuppressionRule>('/suppression-rules', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  updateSuppressionRule: (id: string, payload: SuppressionRuleRequest) => request<SuppressionRule>(`/suppression-rules/${id}`, {
    method: 'PUT',
    body: JSON.stringify(payload)
  }),
  deleteSuppressionRule: (id: string) => request<void>(`/suppression-rules/${id}`, { method: 'DELETE' }),
  executeSuppressionRule: (id: string) => request<{ suppressed: number; error?: string }>(`/suppression-rules/${id}/execute`, { method: 'POST' }),
  reopenCveRecord: (recordId: string) => request<void>(`/suppression-rules/cve-reopen/${recordId}`, { method: 'POST' }),
  reopenAllByRule: (ruleId: string) => request<{ reopened: number }>(`/suppression-rules/${ruleId}/reopen-all`, { method: 'POST' }),
  bulkUpdateFindingWorkflow: (payload: FindingBulkWorkflowRequest) =>
    request<FindingBulkWorkflowResponse>('/findings/bulk-workflow', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  bulkDeleteFindings: (findingIds: string[]) =>
    request<{ deleted: number; message: string }>('/findings/bulk', {
      method: 'DELETE',
      body: JSON.stringify({ findingIds })
    }),
  getVulnIntelSourcesSummary: () => request<VulnIntelSourcesSummary>('/sync-runs/sources-summary'),
  syncNvd: (lookbackHours = 24) => request<SyncTriggerResponse>(`/ingestion/nvd-sync?lookbackHours=${lookbackHours}`, { method: 'POST' }),
  syncNvdFull: (payload?: { apiKey?: string }) => request<SyncTriggerResponse>('/ingestion/nvd-full-sync', {
    method: 'POST',
    body: JSON.stringify({
      apiKey: payload?.apiKey?.trim() || undefined
    })
  }),
  syncKev: () => request<SyncTriggerResponse>('/ingestion/kev-sync', { method: 'POST' }),
  syncGhsa: () => request<SyncTriggerResponse>('/ingestion/ghsa-sync', { method: 'POST' }),
  syncEuvd: () => request<SyncTriggerResponse>('/ingestion/euvd-sync', { method: 'POST' }),
  syncJvn: () => request<SyncTriggerResponse>('/ingestion/jvn-sync', { method: 'POST' }),
  syncMicrosoftCsaf: () => request<SyncTriggerResponse>('/ingestion/csaf/microsoft-sync', { method: 'POST' }),
  syncRedhatCsaf: () => request<SyncTriggerResponse>('/ingestion/csaf/redhat-sync', { method: 'POST' }),
  triggerVexAssertionRepair: () => request<SyncTriggerResponse>('/ingestion/vex-assertion-repair', { method: 'POST' }),
  triggerVexRolloutBackfill: () => request<SyncTriggerResponse>('/ingestion/vex-rollout-backfill', { method: 'POST' }),
  getVexAssertionRepairSummary: () => request<VexAssertionRepairSummary>('/ingestion/vex-assertion-repair/summary'),
  ingestAdvisories: (advisories: unknown[]) => request<IngestionResult>('/ingestion/advisories', {
    method: 'POST',
    body: JSON.stringify({ advisories })
  }),
  getUpgradeRecommendation: (payload: {
    softwareName: string;
    vendor?: string;
    currentVersion?: string;
    eolDate?: string;
    cveIds?: string[];
  }) => request<{ recommendedVersion: string; upgradeNotes: string; urgency: string }>(
    '/upgrade-recommendation',
    { method: 'POST', body: JSON.stringify(payload) }
  ),
  seedDemo: () => request<IngestionResult>('/demo/seed', { method: 'POST' }),
  getEolSummary: () => request<EolSummary>('/eol/status/summary'),
  getEolComponentStatuses: (params?: { filter?: string; page?: number; size?: number }) => {
    const searchParams = new URLSearchParams();
    if (params?.filter) searchParams.set('filter', params.filter);
    if (params?.page != null) searchParams.set('page', String(params.page));
    if (params?.size != null) searchParams.set('size', String(params.size));
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<EolComponentPage>(`/eol/status/components${suffix}`);
  },
  listEolProducts: () => request<EolProductCatalog[]>('/eol/products'),
  listEolProductReleases: (slug: string) => request<EolRelease[]>(`/eol/products/${encodeURIComponent(slug)}/releases`),
  confirmEolMapping: (normalizedKey: string, eolSlug: string) => request<{ status: string }>('/eol/mappings/confirm', {
    method: 'POST',
    body: JSON.stringify({ normalizedKey, eolSlug })
  }),
  listEolUnresolvedMappings: (params?: { page?: number; size?: number }) => {
    const searchParams = new URLSearchParams();
    if (params?.page != null) searchParams.set('page', String(params.page));
    if (params?.size != null) searchParams.set('size', String(params.size));
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<UnresolvedEolMappingPage>(`/eol/mappings/unresolved${suffix}`);
  },
  listEolMappingSuggestions: (normalizedKey: string) =>
    request<EolSlugSuggestion[]>(`/eol/mappings/suggestions?normalizedKey=${encodeURIComponent(normalizedKey)}`),
  getEolPackageStatuses: (params?: { filter?: string; page?: number; size?: number }) => {
    const searchParams = new URLSearchParams();
    if (params?.filter) searchParams.set('filter', params.filter);
    if (params?.page != null) searchParams.set('page', String(params.page));
    if (params?.size != null) searchParams.set('size', String(params.size));
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<PackageEolStatusPage>(`/eol/status/packages${suffix}`);
  },
  getEolPackageAssets: (params: { packageName: string; ecosystem?: string; page?: number; size?: number }) => {
    const searchParams = new URLSearchParams();
    searchParams.set('packageName', params.packageName);
    if (params.ecosystem) searchParams.set('ecosystem', params.ecosystem);
    if (params.page != null) searchParams.set('page', String(params.page));
    if (params.size != null) searchParams.set('size', String(params.size));
    return request<PackageAssetPage>(`/eol/status/packages/assets?${searchParams.toString()}`);
  },
  triggerEolCatalogRefresh: () => request<SyncTriggerResponse>('/eol/admin/refresh/catalog', { method: 'POST' }),
  triggerEolReleaseRefresh: () => request<SyncTriggerResponse>('/eol/admin/refresh/releases', { method: 'POST' }),
  triggerEolMappingResolve: () => request<SyncTriggerResponse>('/eol/admin/refresh/mappings', { method: 'POST' }),
  triggerEolDenormalize: () => request<SyncTriggerResponse>('/eol/admin/refresh/denormalize', { method: 'POST' }),
  triggerEolFullRefresh: () => request<SyncTriggerResponse>('/eol/admin/refresh/full', { method: 'POST' }),
  listSyncRuns: (params?: { category?: 'all' | 'inventory' | 'vulnerability' | 'vuln-intel' | 'processing'; limit?: number }) => {
    const searchParams = new URLSearchParams();
    if (params?.category && params.category.trim().length > 0) {
      searchParams.set('category', params.category.trim());
    }
    if (params?.limit != null) {
      searchParams.set('limit', String(params.limit));
    }
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<SyncRun[]>(`/sync-runs${suffix}`);
  },
  listIngestions: (params?: { sourceSystem?: string }) => {
    const searchParams = new URLSearchParams();
    if (params?.sourceSystem && params.sourceSystem.trim().length > 0) {
      searchParams.set('sourceSystem', params.sourceSystem.trim());
    }
    const suffix = searchParams.size > 0 ? `?${searchParams.toString()}` : '';
    return request<IngestionEvidence[]>(`/ingestions${suffix}`);
  },
  fetchSbomFromEndpoint: (
    payload: {
      assetType: 'APPLICATION' | 'HOST' | 'CONTAINER_IMAGE';
      assetName: string;
      assetIdentifier: string;
      sourceUrl: string;
      sourceLabel?: string;
      authorizationHeader?: string;
    }
  ) => request<{ assetId: string; sbomUploadId: string; componentsIngested: number; findingsGenerated: number }>(
    '/sbom-fetch',
    {
      method: 'POST',
      body: JSON.stringify(payload)
    }
  ),
  getAuthContext: () => request<AuthContext>('/me'),
  getManagedAuthContext: (tenantId: string | null) => request<AuthContext>('/me', undefined, tenantId),
  managedLoginUrl: () => `${API_BASE}/auth/managed/login`,
  managedLogout: () => request<void>('/auth/managed/logout', { method: 'POST' }, null),
  startManagedInvitation: (token: string) => request<{ authorizationUrl: string }>('/auth/managed/invitation', {
    method: 'POST',
    body: JSON.stringify({ token })
  }, null),
  login: (email: string, password: string) => publicRequest<AuthTokenResponse>('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, password })
  }),
  selectTenantContext: (tenantId: string) => request<AuthTokenResponse>('/auth/tenant-context', {
    method: 'POST',
    body: JSON.stringify({ tenantId })
  }),
  clearTenantContext: () => request<AuthTokenResponse>('/auth/tenant-context', {
    method: 'DELETE'
  }),
  listAuthorizedWorkspaces: () => request<AllowedTenant[]>('/auth/authorized-workspaces'),
  listInvitedSupportGrants: () => request<TenantSupportGrant[]>('/auth/support-grants'),
  acceptSupportGrant: (grantId: string) =>
    request<TenantSupportGrant>(`/auth/support-grants/${encodeURIComponent(grantId)}/accept`, {
      method: 'POST'
    }),
  setupPassword: async (password: string) => {
    const csrf = await publicRequest<{ headerName: string; token: string }>('/auth/csrf');
    return publicRequest<AuthTokenResponse>('/auth/setup-password', {
      method: 'POST',
      headers: { 'X-Scout-Setup': '1', [csrf.headerName]: csrf.token },
      body: JSON.stringify({ password })
    });
  },
  startPasswordSetupSession: (setupToken: string) => publicRequest<void>('/auth/setup-session', {
    method: 'POST',
    headers: { 'X-Scout-Setup': '1' },
    body: JSON.stringify({ setupToken })
  }),
  listTestPersonas: () => request<TestPersona[]>('/dev/test-personas'),
  issueTestPersonaToken: (personaKey: string) =>
    request<TestPersonaToken>(`/dev/test-personas/${encodeURIComponent(personaKey)}/token`, {
      method: 'POST'
    }),
  listTenants: () => request<Tenant[]>('/tenants'),
  createTenant: (payload: TenantCreateRequest) =>
    request<Tenant>('/platform/tenants', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  retryTenantProvisioning: (tenantId: string) =>
    request<Tenant>(`/platform/tenants/${encodeURIComponent(tenantId)}/provisioning-retry`, {
      method: 'POST'
    }),
  extendTenantDemoExpiry: (tenantId: string, payload: { expiresAt: string }) =>
    request<Tenant>(`/platform/tenants/${encodeURIComponent(tenantId)}/demo-expiry`, {
      method: 'PATCH',
      body: JSON.stringify(payload)
    }),
  updateTenantStatus: (tenantId: string, status: 'ACTIVE' | 'SUSPENDED') =>
    request<Tenant>(`/platform/tenants/${encodeURIComponent(tenantId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status })
    }),
  getTenantSchemaStatus: () =>
    request<TenantSchemaStatusPage>('/platform/tenant-schema-status?page=0&size=200'),
  recoverTenantOwner: (tenantId: string, payload: TenantOwnerRecoveryRequest) =>
    request<Tenant>(`/platform/tenants/${encodeURIComponent(tenantId)}/owner-recovery`, {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  deleteTenant: (tenantId: string) =>
    request<void>(`/platform/tenants/${encodeURIComponent(tenantId)}`, {
      method: 'DELETE'
    }),
  listPlatformUsers: () => request<PlatformUser[]>('/platform/users'),
  listInventoryConnectorHealth: () => request<InventoryConnectorHealth[]>('/platform/inventory-connectors/health'),
  upsertPlatformUser: (payload: PlatformUserRequest) =>
    request<PlatformUser>('/platform/users', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  issuePlatformUserSetupLink: (userId: string) =>
    request<PlatformUserSetupLink>(`/platform/users/${encodeURIComponent(userId)}/setup-link`, {
      method: 'POST'
    }),
  revokePlatformUserRole: (userId: string, role: string) =>
    request<void>(`/platform/users/${encodeURIComponent(userId)}/roles/${encodeURIComponent(role)}`, {
      method: 'DELETE'
    }),
  listTenantMembers: (tenantId: string) =>
    request<TenantMember[]>(`/tenants/${encodeURIComponent(tenantId)}/members`),
  addTenantMember: (tenantId: string, payload: TenantMemberRequest) =>
    request<TenantMember>(`/tenants/${encodeURIComponent(tenantId)}/members`, {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  updateTenantMember: (tenantId: string, memberId: string, payload: TenantMemberUpdateRequest) =>
    request<TenantMember>(`/tenants/${encodeURIComponent(tenantId)}/members/${encodeURIComponent(memberId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload)
    }),
  deleteTenantMember: (tenantId: string, memberId: string) =>
    request<void>(`/tenants/${encodeURIComponent(tenantId)}/members/${encodeURIComponent(memberId)}`, {
      method: 'DELETE'
    }),
  listTenantSupportGrants: (tenantId: string) =>
    request<TenantSupportGrant[]>(`/tenants/${encodeURIComponent(tenantId)}/support-grants`),
  createTenantSupportGrant: (tenantId: string, payload: TenantSupportGrantRequest) =>
    request<TenantSupportGrant>(`/tenants/${encodeURIComponent(tenantId)}/support-grants`, {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  revokeTenantSupportGrant: (tenantId: string, grantId: string) =>
    request<TenantSupportGrant>(`/tenants/${encodeURIComponent(tenantId)}/support-grants/${encodeURIComponent(grantId)}`, {
      method: 'DELETE'
    }),
  grantPlatformOwnerMembership: (tenantId: string, payload: PlatformOwnerTenantMembershipRequest) =>
    request<TenantMember>(`/tenants/${encodeURIComponent(tenantId)}/platform-memberships`, {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  listTenantInvites: (tenantId: string) =>
    request<TenantInvite[]>(`/tenants/${encodeURIComponent(tenantId)}/invites`),
  createTenantInvite: (tenantId: string, payload: TenantInviteRequest) =>
    request<TenantInvite>(`/tenants/${encodeURIComponent(tenantId)}/invites`, {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  createTenantBulkInvites: (tenantId: string, payload: { invites: TenantInviteRequest[] }) =>
    request<TenantBulkInviteResponse>(`/tenants/${encodeURIComponent(tenantId)}/invites/bulk`, {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  resendTenantInvite: (tenantId: string, inviteId: string) =>
    request<TenantInvite>(`/tenants/${encodeURIComponent(tenantId)}/invites/${encodeURIComponent(inviteId)}/resend`, {
      method: 'POST'
    }),
  cancelTenantInvite: (tenantId: string, inviteId: string) =>
    request<void>(`/tenants/${encodeURIComponent(tenantId)}/invites/${encodeURIComponent(inviteId)}`, {
      method: 'DELETE'
    }),
  listBomIngestKeys: () => request<BomIngestKey[]>('/bom/ingest-keys'),
  createBomIngestKey: (payload: { name: string; expiresInDays?: number }) =>
    request<CreatedBomIngestKey>('/bom/ingest-keys', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  revokeBomIngestKey: (keyId: string) =>
    request<void>(`/bom/ingest-keys/${encodeURIComponent(keyId)}`, { method: 'DELETE' }),
  listServiceAccounts: () => request<ServiceAccount[]>('/service-accounts'),
  createServiceAccount: (payload: ServiceAccountRequest) =>
    request<ServiceAccount>('/service-accounts', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  deactivateServiceAccount: (accountId: string) =>
    request<ServiceAccount>(`/service-accounts/${encodeURIComponent(accountId)}/deactivate`, {
      method: 'POST'
    }),
  reactivateServiceAccount: (accountId: string) =>
    request<ServiceAccount>(`/service-accounts/${encodeURIComponent(accountId)}/reactivate`, {
      method: 'POST'
    }),
  deleteServiceAccount: (accountId: string) =>
    request<void>(`/service-accounts/${encodeURIComponent(accountId)}`, {
      method: 'DELETE'
    }),
  listAuditEvents: () => request<AuditEvent[]>('/audit-events'),
  listPlatformUserAuditEvents: () => request<AuditEvent[]>('/audit-events/platform-users'),
  exportAuditEventsCsv: async (): Promise<{ filename: string; csv: string }> => {
    const headers = buildApiHeaders(undefined, false);
    const response = await fetch(`${API_BASE}/audit-events/export`, { headers, credentials: 'include' });
    if (!response.ok) {
      throw await parseApiError(response);
    }
    const disposition = response.headers.get('content-disposition') ?? '';
    const match = /filename="?([^";]+)"?/i.exec(disposition);
    const filename = match?.[1] ?? 'vulnwatch-audit-events.csv';
    return { filename, csv: await response.text() };
  },
  bomFetch: (payload: BomFetchPayload) =>
    request<IngestionJobAccepted>('/bom/fetch', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  getIngestionJob: (jobId: string) =>
    request<IngestionJob>(`/ingestion-jobs/${encodeURIComponent(jobId)}`),
  listIngestionJobs: (page = 0, size = 25) =>
    request<IngestionJobPage>(`/ingestion-jobs?page=${page}&size=${size}`),
  createBomUpload: (payload: BomUploadMetadata & { filename: string; size: number; sha256: string }, key: string) =>
    request<BomUploadTicket>('/bom/uploads', {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify(payload)
    }),
  completeBomUpload: (uploadId: string) =>
    request<BomUploadStatus>(`/bom/uploads/${encodeURIComponent(uploadId)}/complete`, { method: 'POST' }),
  bomUpload: async (formData: FormData): Promise<BomIngestionResult> => {
    const headers = buildApiHeaders(undefined, false);
    if (managedBrowserAuthEnabled) await addManagedCsrf(headers);
    const response = await fetch(`${API_BASE}/bom/upload`, { method: 'POST', body: formData, headers, credentials: 'include' });
    if (!response.ok) throw await parseApiError(response);
    return response.json() as Promise<BomIngestionResult>;
  },
  getFindingAutomationScopeOptions: () => request<AutomationScopeOptions>('/finding-automation/scope-options'),
  listFindingAutomationPolicies: () => request<AutomationPolicyRecord[]>('/finding-automation/policies'),
  saveFindingAutomationPolicy: (id: string | null, policy: AutomationPolicy) => request<{id: string}>(`/finding-automation/policies${id ? `/${encodeURIComponent(id)}` : ''}`, { method: id ? 'PUT' : 'POST', body: JSON.stringify(policy) }),
  deleteFindingAutomationPolicy: (id: string) => request<void>(`/finding-automation/policies/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  previewFindingAutomation: (policy: AutomationPolicy) => request<AutomationPreview[]>('/finding-automation/preview', { method: 'POST', body: JSON.stringify(policy) }),
  executeFindingAutomation: (id: string, requestKey: string) => request<{id: string}>(`/finding-automation/policies/${encodeURIComponent(id)}/execute`, { method: 'POST', body: JSON.stringify({ requestKey }) }),
  listFindingAutomationRuns: () => request<AutomationRun[]>('/finding-automation/runs'),
  retryFindingAutomationRun: (id: string) => request<void>(`/finding-automation/runs/${encodeURIComponent(id)}/retry`, { method: 'POST' }),
  retryFindingAutomationIncident: (id: string) => request<void>(`/finding-automation/incidents/${encodeURIComponent(id)}/retry`, {method: 'POST'}),
  getFindingAutomationItems: (id: string) => request<AutomationItem[]>(`/finding-automation/runs/${encodeURIComponent(id)}/items`),
  getApplicationFindings: (id: string, page = 0, size = 50) => request<FindingPage>(`/bom/applications/${encodeURIComponent(id)}/findings?page=${page}&size=${size}`),
  listBomApplications: () => request<Array<{id: string; name: string; identifier: string}>>('/bom/applications'),
  bindBomApplication: (payload: { applicationId?: string; creationKey?: string; name?: string; bomType: BomType; scope: string; source: string }) =>
    request<{ applicationId: string; assetName: string; assetIdentifier: string; sourceId: string; scope: string }>('/bom/applications/binding', { method: 'POST', body: JSON.stringify(payload) }),
  listBomSources: (assetId?: string) =>
    request<BomSource[]>(`/bom/sources${assetId ? `?assetId=${encodeURIComponent(assetId)}` : ''}`),
  getApplicationRisk: () =>
    request<ApplicationRiskSummary[]>('/bom/application-risk'),
  listBomComponentSummaries: (applicationId?: string) =>
    request<BomComponentSummaryItem[]>(`/bom/components/summary${applicationId ? `?applicationId=${encodeURIComponent(applicationId)}` : ''}`),
  listBomComponents: (page = 0, size = 2000) =>
    request<BomComponentSummaryItem[]>(`/bom/components?page=${page}&size=${size}`),
  getApplicationEvaluationWarnings: (applicationId: string) =>
    request<ApplicationEvaluationWarning[]>(`/bom/evaluations/application/${encodeURIComponent(applicationId)}/warnings`),
  getApplicationEvaluationStatus: (applicationId: string) =>
    request<{ activeBomCount: number; jobs: BomEvaluationJob[]; lastAssessedAt: string | null }>(`/bom/evaluations/application/${encodeURIComponent(applicationId)}`),
  listBomEvaluationApplications: () => request<Array<{id: string; name: string}>>('/bom/evaluations/applications'),
  previewBomEvaluationScope: (payload: { scope: string; targetId?: string; mode: string }) => request<{ bomCount: number; componentCount: number }>('/bom/evaluations/scope/preview', { method: 'POST', body: JSON.stringify(payload) }),
  startBomEvaluationScope: (payload: { scope: string; targetId?: string; mode: string }) => request<Array<{ id: string; bomId: string }>>('/bom/evaluations/scope', { method: 'POST', body: JSON.stringify(payload) }),
  recentBomEvaluations: () => request<BomEvaluationJob[]>('/bom/evaluations'),
  listBomEvaluations: (bomId: string) => request<BomEvaluationJob[]>(`/bom/evaluations/bom/${encodeURIComponent(bomId)}`),
  startBomEvaluation: (bomId: string, mode: string) => request<{ id: string }>(`/bom/evaluations/bom/${encodeURIComponent(bomId)}`, { method: 'POST', body: JSON.stringify({ mode }) }),
  getBomEvaluationEvents: (id: string) => request<BomEvaluationEvent[]>(`/bom/evaluations/${encodeURIComponent(id)}/events`),
  getBomEvaluationOutcomes: (id: string) => request<Array<{ unit_kind: string; status: string; outcome: string | null; count: number }>>(`/bom/evaluations/${encodeURIComponent(id)}/outcomes`),
  cancelBomEvaluation: (id: string) => request<void>(`/bom/evaluations/${encodeURIComponent(id)}/cancel`, { method: 'POST' }),
  retryBomEvaluation: (id: string) => request<void>(`/bom/evaluations/${encodeURIComponent(id)}/retry`, { method: 'POST' }),
  getBomEvaluationSchedule: (bomId: string) => request<{ enabled: boolean; interval_hours: number; mode: string }>(`/bom/evaluations/bom/${encodeURIComponent(bomId)}/schedule`),
  saveBomEvaluationSchedule: (bomId: string, payload: { enabled: boolean; intervalHours: number; mode: string }) => request<void>(`/bom/evaluations/bom/${encodeURIComponent(bomId)}/schedule`, { method: 'PUT', body: JSON.stringify(payload) }),
  getBomCorrelationExplanations: (componentId: string) => request<Array<{ advisory: string; state: string; reason: string | null; detail: string | null; matchedBy: string | null; source: string | null; confidence: number | null; evaluatedAt: string | null }>>(`/bom/components/${encodeURIComponent(componentId)}/correlation`),
  getBomComponentFindings: (componentId: string) =>
    request<Finding[]>(`/bom/components/${encodeURIComponent(componentId)}/findings`),
  getBomComponentDetail: (componentId: string) =>
    request<BomComponentDetail>(`/bom/components/${encodeURIComponent(componentId)}`),
  getApplicationCves: (assetId: string) =>
    request<ApplicationCveItem[]>(`/bom/assets/${encodeURIComponent(assetId)}/cves`),
  listBomInventory: (page = 0, size = 50) =>
    request<BomInventoryItem[]>(`/bom/inventory?page=${page}&size=${size}`),
  getBomDashboard: () =>
    request<BomDashboard>('/bom/dashboard'),
  getBomSupportMatrix: () =>
    request<BomSupportMatrix>('/bom/support'),
  getBomDetail: (bomId: string) =>
    request<BomDetail>(`/bom/inventory/${encodeURIComponent(bomId)}`),
  getBomLineage: (bomId: string) =>
    request<BomLineageItem[]>(`/bom/inventory/${encodeURIComponent(bomId)}/lineage`),
  listCbomAssetsForBom: (bomId: string) =>
    request<CbomBomAsset[]>(`/bom/inventory/${encodeURIComponent(bomId)}/cbom-assets`),
  deleteBom: (bomId: string) =>
    request<void>(`/bom/inventory/${encodeURIComponent(bomId)}`, { method: 'DELETE' }),
  listAiBomDeclaredResources: (deploymentState?: 'UNVERIFIED' | 'LINKED' | 'AMBIGUOUS') =>
    request<AiBomDeclaredResource[]>(
      `/bom/declared-resources${deploymentState ? `?deploymentState=${deploymentState}` : ''}`),
  listAiBomSetupActions: () =>
    request<BomSetupAction[]>('/bom/declared-resources/setup-actions'),
  listEndpointAiTools: () =>
    request<EndpointAiToolsSummary>('/inventory/ai-tools'),
  listEndpointAiToolMachines: (toolKey: string) =>
    request<EndpointAiToolMachines>(`/inventory/ai-tools/${encodeURIComponent(toolKey)}/machines`),
  getAiBomDeclaredResource: (resourceId: string) =>
    request<AiBomDeclaredResourceDetail>(`/bom/declared-resources/${encodeURIComponent(resourceId)}`),
  getAiBomDeclaredResourceFindings: (resourceId: string) =>
    request<Finding[]>(`/bom/declared-resources/${encodeURIComponent(resourceId)}/findings`),
  getAiBomCorrelationEvidence: (resourceId: string, history = false, page = 0) =>
    request<AiBomCorrelationEvidence>(`/bom/declared-resources/${encodeURIComponent(resourceId)}/correlation?history=${history}&page=${page}&size=50`),
  proposeAiBomMapping: (resourceId: string, artifactId: string) =>
    request<AiBomDeclaredResource>(`/bom/declared-resources/${encodeURIComponent(resourceId)}/mapping/propose`, {
      method: 'POST',
      body: JSON.stringify({ artifactId }),
    }),
  approveAiBomMapping: (resourceId: string) =>
    request<AiBomDeclaredResource>(`/bom/declared-resources/${encodeURIComponent(resourceId)}/mapping/approve`, {
      method: 'POST',
    }),
  removeAiBomMapping: (resourceId: string) =>
    request<AiBomDeclaredResource>(`/bom/declared-resources/${encodeURIComponent(resourceId)}/mapping/remove`, {
      method: 'POST',
    }),
  listCbomPosture: () =>
    request<CbomPostureSummary[]>('/bom/cbom/posture'),
  getCbomPosture: (assetId: string) =>
    request<CbomPostureSummary>(`/bom/cbom/posture/${encodeURIComponent(assetId)}`),
  listCbomComponents: (assetId: string, page = 0, size = 100) =>
    request<CbomComponent[]>(`/bom/cbom/components?assetId=${encodeURIComponent(assetId)}&page=${page}&size=${size}`),
  listCbomFindings: (assetId: string, severity?: string) => {
    const params = new URLSearchParams({ assetId });
    if (severity) params.set('severity', severity);
    return request<CbomRiskFinding[]>(`/bom/cbom/findings?${params.toString()}`);
  },
  getCbomSuppressionSettings: () =>
    request<CbomSuppressionSettings>('/bom/cbom/suppression-settings'),
  updateCbomSuppressionSettings: (payload: CbomSuppressionSettingsUpdate) =>
    request<CbomSuppressionSettings>('/bom/cbom/suppression-settings', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  listCbomAssessments: (bomId: string) =>
    request<CbomAssessment[]>(`/bom/cbom/assessments?bomId=${encodeURIComponent(bomId)}`),
  requestCbomAssessment: (bomId: string) =>
    request<IngestionJobAccepted>(`/bom/cbom/assessments/${encodeURIComponent(bomId)}`, { method: 'POST' }),
  getCbomPolicyProfile: () => request<CbomPolicyProfileSelection>('/bom/cbom/policy-profile'),
  putCbomPolicyProfile: (payload: { profileId: string; overrides: PqcProfileOverrides; maxEvidenceAgeDays: number }) =>
    request<CbomPolicyProfileSelection>('/bom/cbom/policy-profile', { method: 'PUT', body: JSON.stringify(payload) }),
  getCbomApplications: (filter: CbomReadinessFilter, cursor?: string | null, limit = 50) =>
    request<CbomApplicationPage>(`/bom/cbom/applications${readinessSearch(filter, { limit: String(limit), ...(cursor ? { cursor } : {}) })}`),
  getCbomApplicationSummary: (filter: CbomReadinessFilter = {}) =>
    request<CbomReadinessSummary>(`/bom/cbom/applications/summary${readinessSearch(filter)}`),
  getCbomApplication: (assetId: string) => request<CbomApplicationDetail>(`/bom/cbom/applications/${encodeURIComponent(assetId)}`),
  putCbomApplicationDataSecrecy: (assetId: string, dataSecrecyYears: number | null) =>
    request<CbomApplicationDetail>(`/bom/cbom/applications/${encodeURIComponent(assetId)}/data-secrecy`,
      { method: 'PUT', body: JSON.stringify({ dataSecrecyYears }) }),
  getCryptoLibraryOverrides: () => request<CryptoLibraryOverrides>('/bom/cbom/library-overrides'),
  putCryptoLibraryOverrides: (payload: Array<Pick<CryptoLibraryOverride, 'purlName' | 'status' | 'note' | 'mlKemMinVersion' | 'mlDsaMinVersion' | 'slhDsaMinVersion' | 'hybridTlsMinVersion'>>) =>
    request<CryptoLibraryOverrides>('/bom/cbom/library-overrides', { method: 'PUT', body: JSON.stringify(payload) }),
  getCryptoLibraryCatalog: () => request<CryptoLibraryCatalogEntry[]>('/crypto-library-catalog'),
  getCbomRuleConfiguration: () =>
    request<CbomRuleConfiguration>('/bom/cbom/governance/rules'),
  previewCbomRuleConfiguration: (payload: CbomRuleConfigurationRequest) =>
    request<CbomRuleImpactPreview>('/bom/cbom/governance/rules/preview', { method: 'POST', body: JSON.stringify(payload) }),
  updateCbomRuleConfiguration: (payload: CbomRuleConfigurationRequest) =>
    request<CbomRuleConfiguration>('/bom/cbom/governance/rules', { method: 'PUT', body: JSON.stringify(payload) }),
  getCbomBlastRadius: (componentId: string, depth = 3) =>
    request<CbomBlastRadius>(`/bom/cbom/blast-radius?componentId=${encodeURIComponent(componentId)}&depth=${depth}`),
  listCbomContradictions: (status = 'OPEN') =>
    request<CbomContradiction[]>(`/bom/cbom/contradictions?status=${encodeURIComponent(status)}`),
  reviewCbomContradiction: (id: string, payload: { decision: 'ACCEPTED_A' | 'ACCEPTED_B' | 'DISMISSED'; note: string; version: number }) =>
    request<CbomContradiction>(`/bom/cbom/contradictions/${encodeURIComponent(id)}/review`, { method: 'POST', body: JSON.stringify(payload) }),
  listCbomGatePolicies: () => request<CbomGatePolicy[]>('/bom/cbom/governance/gate-policies'),
  saveCbomGatePolicy: (environment: string, payload: { failOnSeverities: string[]; minimumCompleteness: number; blockOnInvalid: boolean; version?: number }) =>
    request<CbomGatePolicy>(`/bom/cbom/governance/gate-policies/${encodeURIComponent(environment)}`, { method: 'PUT', body: JSON.stringify(payload) }),
  getCbomPqcProgress: () => request<CbomPqcProgress>('/bom/cbom/pqc/progress'),
  createCbomPqcCampaign: (payload: { name: string; dueAt: string; assigneePrincipalId?: string; environment?: string }) =>
    request<{ summary: { id: string; name: string } }>('/bom/cbom/pqc/campaigns', { method: 'POST', body: JSON.stringify(payload) }),
  getCbomPortfolio: (groupBy: string) => request<CbomPortfolio>(`/bom/cbom/portfolio?groupBy=${encodeURIComponent(groupBy)}`),
  getCryptoRemediationQueue: () =>
    request<CryptoRemediationQueue>('/bom/cbom/remediation/queue'),
  getCryptoRemediationEffectiveness: (days = 90) =>
    request<CryptoEffectiveness>(`/bom/cbom/remediation/effectiveness?days=${days}`),
  createCampaignFromFindings: (payload: {
    name: string; summary?: string; findingIds: string[]; dueAt?: string; assigneePrincipalId?: string; launchNote?: string;
  }) => request<{ summary: { id: string; name: string } }>('/campaigns/from-findings', { method: 'POST', body: JSON.stringify(payload) }),
  /** Phase 0B §4.5: cursor-paged campaign members (at most 200 per page). */
  listCampaignMembers: (campaignId: string, params?: CampaignMemberQuery) => {
    const search = new URLSearchParams();
    if (params?.cursor) search.set('cursor', params.cursor);
    if (params?.q) search.set('q', params.q);
    if (params?.limit) search.set('limit', String(params.limit));
    if (params?.includeHidden) search.set('includeHidden', 'true');
    if (params?.outcome) search.set('outcome', params.outcome);
    if (params?.groupBy) search.set('groupBy', params.groupBy);
    if (params?.bucket) search.set('bucket', params.bucket);
    if (params?.teamId) search.set('teamId', params.teamId);
    const query = search.toString();
    return request<CampaignMemberPage>(`/campaigns/${encodeURIComponent(campaignId)}/members${query ? `?${query}` : ''}`);
  },
  /** Phase 0B §4.2: writes nothing; returns member count, owner distribution, exclusions and teams without a channel. */
  previewCampaign: (payload: CampaignCreateRequest) =>
    request<CampaignPreview>('/campaigns/preview', { method: 'POST', body: JSON.stringify(payload) }),
  /** Saves CVEs into a CVE-scoped campaign; 400 for an unknown or already tracked CVE, 409 for a findings or closed campaign. */
  addCampaignCves: (campaignId: string, cveIds: string[]) =>
    request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}/cves`, {
      method: 'POST',
      body: JSON.stringify({ cveIds })
    }),
  addCampaignSoftware: (campaignId: string, softwareIdentityIds: string[]) =>
    request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}/software`, {
      method: 'POST',
      body: JSON.stringify({ softwareIdentityIds })
    }),
  addCampaignMembers: (campaignId: string, findingIds: string[]) =>
    request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}/members`, {
      method: 'POST',
      body: JSON.stringify({ findingIds })
    }),
  listCampaignOwnerBuckets: (campaignId: string, groupBy: CampaignOwnerGrouping = 'current') =>
    request<OwnerBucket[]>(`/campaigns/${encodeURIComponent(campaignId)}/owner-buckets?groupBy=${groupBy}`),
  getCampaignReconciliation: (campaignId: string) =>
    request<CampaignReconciliation>(`/campaigns/${encodeURIComponent(campaignId)}/reconciliation`),
  /** Phase 0B §3.7: preview or assign an owner on one occurrence (never every occurrence of the package). */
  previewOccurrenceAssignment: (kind: OccurrenceKind, rowId: string, teamId: string) =>
    request<OccurrenceAssignmentPreview>(`/ownership/occurrences/${kind}/${encodeURIComponent(rowId)}/manual-assignment/preview`, {
      method: 'POST', body: JSON.stringify({ teamId })
    }),
  assignOccurrenceOwner: (kind: OccurrenceKind, rowId: string, payload: OccurrenceAssignmentRequest, idempotencyKey?: string) =>
    request<OccurrenceAssignmentPreview>(`/ownership/occurrences/${kind}/${encodeURIComponent(rowId)}/manual-assignment`, {
      method: 'POST',
      body: JSON.stringify(payload),
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined
    }),
  /** Release 3 C5: the same manual assignment for any ownership subject (`/subjects/{type}/{id}`). */
  previewSubjectManualAssignment: (subjectType: string, subjectId: string, teamId: string) =>
    request<OccurrenceAssignmentPreview>(`/ownership/subjects/${encodeURIComponent(subjectType)}/${encodeURIComponent(subjectId)}/manual-assignment/preview`, {
      method: 'POST', body: JSON.stringify({ teamId })
    }),
  createSubjectManualAssignment: (subjectType: string, subjectId: string, payload: OccurrenceAssignmentRequest, idempotencyKey?: string) =>
    request<OccurrenceAssignmentPreview>(`/ownership/subjects/${encodeURIComponent(subjectType)}/${encodeURIComponent(subjectId)}/manual-assignment`, {
      method: 'POST',
      body: JSON.stringify(payload),
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined
    }),
  revokeSubjectManualAssignment: (subjectType: string, subjectId: string, reason?: string) =>
    request<void>(`/ownership/subjects/${encodeURIComponent(subjectType)}/${encodeURIComponent(subjectId)}/manual-assignment/revoke`, {
      method: 'POST', body: JSON.stringify({ reason: reason ?? null })
    }),
  /** Active workspace members for pickers: `{id, displayName}` only, never an email. */
  listOwnershipPrincipals: (params: { q?: string; limit?: number } = {}) => {
    const search = new URLSearchParams();
    if (params.q) search.set('q', params.q);
    if (params.limit) search.set('limit', String(params.limit));
    return request<OwnershipPrincipal[]>(`/ownership/principals?${search.toString()}`);
  },
  getOwnershipPrincipal: (id: string) => request<OwnershipPrincipal>(`/ownership/principals/${encodeURIComponent(id)}`),
  previewTickets: (payload: TicketPreviewRequest) =>
    request<TicketPreview>('/tickets/preview', { method: 'POST', body: JSON.stringify(payload) }),
  getCbomOverview: () =>
    request<CbomOverview>('/bom/cbom/overview'),
  getCbomTrends: (days = 90) =>
    request<CbomTrends>(`/bom/cbom/trends?days=${days}`),
  listCbomInventory: (filters: CbomInventoryFilters, page = 0, size = 50) => {
    const params = new URLSearchParams({ page: String(page), size: String(size) });
    Object.entries(filters).forEach(([key, value]) => { if (value) params.set(key, value); });
    return request<CbomInventoryPage>(`/bom/cbom/inventory?${params.toString()}`);
  },
  getCbomComponentDetail: (componentId: string) =>
    request<CbomComponentDetail>(`/bom/cbom/components/${encodeURIComponent(componentId)}`),
  getCbomSemanticDiff: (bomId: string, baselineBomId?: string) =>
    request<CbomSemanticDiff>(`/bom/inventory/${encodeURIComponent(bomId)}/diff${baselineBomId ? `?baselineBomId=${encodeURIComponent(baselineBomId)}` : ''}`),
  listCbomReports: (bomId: string) =>
    request<CbomReport[]>(`/bom/inventory/${encodeURIComponent(bomId)}/reports`),
  requestCbomReport: (bomId: string, assessmentRunId: string, format: 'JSON' | 'HTML', idempotencyKey: string) =>
    request<CbomReport>(`/bom/inventory/${encodeURIComponent(bomId)}/reports`, {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
      body: JSON.stringify({ assessmentRunId, format }),
    }),
  regenerateCbomReport: (bomId: string, reportId: string, idempotencyKey: string) =>
    request<CbomReport>(`/bom/inventory/${encodeURIComponent(bomId)}/reports/${encodeURIComponent(reportId)}/regenerate`, {
      method: 'POST',
      headers: { 'Idempotency-Key': idempotencyKey },
    }),
  downloadCbomReport: async (bomId: string, reportId: string) => {
    const headers = buildApiHeaders(undefined, false);
    const response = await fetch(
      `${API_BASE}/bom/inventory/${encodeURIComponent(bomId)}/reports/${encodeURIComponent(reportId)}/download`,
      { headers, credentials: 'include' });
    if (!response.ok) throw await parseApiError(response);
    const disposition = response.headers.get('content-disposition') ?? '';
    const filename = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? 'cbom-assessment-report';
    return { filename, blob: await response.blob(), checksum: response.headers.get('x-content-sha256') };
  },
  getCbomPortfolioReadiness: (groupBy: CbomReadinessGroupBy) =>
    request<CbomPortfolioReadiness>(`/bom/cbom/portfolio/readiness?groupBy=${encodeURIComponent(groupBy)}`),
  getCbomReadinessTrend: (days = 180) => request<CbomReadinessTrendPoint[]>(`/bom/cbom/portfolio/readiness/trend?days=${days}`),
  getCbomFindingMigration: (cbomFindingId: string, findingId?: string) =>
    request<CbomFindingMigration>(`/bom/cbom/findings/${encodeURIComponent(cbomFindingId)}/migration${findingId ? `?findingId=${encodeURIComponent(findingId)}` : ''}`),
  downloadCbomApplicationExport: async (assetId: string, specVersion: '1.6' | '1.7' = '1.6') => {
    const headers = buildApiHeaders(undefined, false);
    const response = await fetch(`${API_BASE}/bom/cbom/applications/${encodeURIComponent(assetId)}/cbom?specVersion=${specVersion}`,
      { headers, credentials: 'include' });
    if (!response.ok) throw await parseApiError(response);
    const disposition = response.headers.get('content-disposition') ?? '';
    const filename = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? `cbom-${assetId}.cdx.json`;
    return { filename, blob: await response.blob(), checksum: null as string | null };
  },
  downloadCbomApplicationReport: async (assetId: string, format: 'json' | 'csv' | 'html' | 'pdf') => {
    const headers = buildApiHeaders(undefined, false);
    const response = await fetch(`${API_BASE}/bom/cbom/applications/${encodeURIComponent(assetId)}/report?format=${format}`,
      { headers, credentials: 'include' });
    if (!response.ok) throw await parseApiError(response);
    const disposition = response.headers.get('content-disposition') ?? '';
    const filename = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? `pqc-readiness.${format}`;
    return { filename, blob: await response.blob(), checksum: response.headers.get('x-report-checksum') };
  },
  downloadCbomAssessmentReport: async (runId: string, format: 'json' | 'html') => {
    const headers = buildApiHeaders(undefined, false);
    const response = await fetch(`${API_BASE}/bom/cbom/assessments/${encodeURIComponent(runId)}/report?format=${format}`, { headers, credentials: 'include' });
    if (!response.ok) throw await parseApiError(response);
    const disposition = response.headers.get('content-disposition') ?? '';
    const filename = /filename="?([^";]+)"?/i.exec(disposition)?.[1] ?? `cbom-assessment.${format}`;
    return { filename, blob: await response.blob(), checksum: response.headers.get('x-content-sha256') };
  },
};

export type AiBaseline = {
  artifactId: string; digestKind: string; approvalStatus: string;
  approvedBy: string | null; approvedAt: string | null; sourceRunId: string | null;
};
export type AiBaselineObservation = {
  digestKind: string; comparisonOutcome: string; sourceRunId: string; observedAt: string; stale: boolean; changedFields?: string[]; observationVersion?: string | null;
};
export type AiBaselineHistory = {
  id: string; digestKind: string; action: string; actor: string | null; sourceRunId: string | null; recordedAt: string;
};

export interface BomEvaluationJob {
  id: string; bom_id: string; scope_component_id?: string | null; mode: string; status: 'QUEUED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'CANCELLED';
  findings_created?: number; findings_updated?: number; phase?: string; failure_code?: string | null; total: number; processed: number; warnings: number; attempts: number;
  created_at: string; updated_at: string; started_at: string | null; completed_at: string | null;
}
export interface BomEvaluationEvent { id: number; level: 'INFO' | 'SUCCESS' | 'WARNING' | 'ERROR'; code: string; message: string; created_at: string; }

export interface ApplicationEvaluationWarning {
  component: string;
  version: string | null;
  identity: string;
  reasonCode: string;
  reason: string;
  bomTypes: string[];
  occurrences: number;
}
