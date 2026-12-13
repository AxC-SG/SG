/** Canonical (deduplicated) host: source assets from several tools that describe the same machine. */
export type CanonicalAssetSummary = {
  id: string;
  assetType: string;
  displayName: string;
  status: 'ACTIVE' | 'MERGED_INTO' | 'RETIRED';
  memberCount: number;
  sources: string[];
  inCmdb: boolean;
  inCloud: boolean;
  inPatchTool: boolean;
  gaps: string[];
  createdAt: string | null;
  updatedAt: string | null;
  /** The oldest member: the source asset whose detail page represents this canonical asset. */
  primaryAssetId: string | null;
};

export type CanonicalAssetMember = {
  assetId: string;
  name: string;
  identifier: string;
  state: string | null;
  sourceSystem: string | null;
  cloudProvider: string | null;
  cloudInstanceId: string | null;
  serialNumber: string | null;
  fqdn: string | null;
  shortHostname: string | null;
  environment: string | null;
  businessCriticality: string | null;
  linkedBy: 'RULE' | 'MANUAL';
  linkedAt: string | null;
};

export type CanonicalAssetEdge = {
  leftAssetId: string;
  rightAssetId: string;
  rule: string;
  matchedValues: Record<string, unknown>;
  pinned: boolean;
  actor: string | null;
  createdAt: string | null;
};

export type CanonicalAssetDetail = {
  summary: CanonicalAssetSummary;
  mergedIntoId: string | null;
  attributes: { state: string | null; environment: string | null; businessCriticality: string | null; cloudProvider: string | null };
  members: CanonicalAssetMember[];
  edges: CanonicalAssetEdge[];
};

export type LinkPreview = {
  action: 'LINK' | 'UNLINK' | 'RESOLVE';
  canonicalAssetId: string | null;
  assetId: string | null;
  affectedCanonicalAssetIds: string[];
  membersBefore: number;
  membersAfter: number;
  previewToken: string;
};

export type Page<T> = { items: T[]; page: number; size: number; total: number };

export type ReviewAsset = {
  assetId: string;
  name: string;
  identifier: string;
  assetType: string;
  sourceSystem: string | null;
  cloudInstanceId: string | null;
  cmdbObjectId: string | null;
  serialNumber: string | null;
  biosUuid: string | null;
  fqdn: string | null;
  shortHostname: string | null;
  macAddresses: string[];
  privateIps: string[];
  canonicalAssetId: string | null;
};

export type ReviewItemKind = 'CONFLICT' | 'SUGGESTION' | 'OVERSIZE' | 'SAME_SOURCE';

export type ReviewItem = {
  id: string;
  kind: ReviewItemKind;
  status: 'OPEN' | 'RESOLVED' | 'OBSOLETE';
  assetIds: string[];
  evidence: Record<string, unknown>;
  resolution: 'LINK' | 'KEEP_SEPARATE' | null;
  resolvedBy: string | null;
  resolvedAt: string | null;
  createdAt: string | null;
  lastSeenAt: string | null;
  assets: ReviewAsset[];
};

export type CoverageGaps = {
  canonicalAssets: number;
  missingCmdb: number;
  missingPatchTool: number;
  assets: Page<CanonicalAssetSummary>;
};

/** Consumers that switch from per-source assets to canonical assets, per tenant (§10.3). */
export type CanonicalReader = 'INVENTORY_HOSTS' | 'ASSET_COUNTS' | 'FINDINGS_GROUPING' | 'SLA' | 'OWNERSHIP' | 'TICKETS' | 'CAMPAIGNS';
export type CanonicalReaders = Record<CanonicalReader, boolean>;

export type ExclusionKind = 'SERIAL' | 'BIOS_UUID' | 'MAC' | 'HOSTNAME' | 'IP';
export type Exclusion = { id: string; kind: ExclusionKind; value: string; reason: string | null; createdBy: string; createdAt: string };

export type CanonicalOwner = {
  status: 'OWNED' | 'UNOWNED' | 'CONFLICT';
  teamId: string | null;
  teamName: string | null;
  sourceKind: string | null;
  fromAssetId: string | null;
  conflictingTeamIds: string[];
};

export type FindingGroup = {
  canonicalAssetId: string | null;
  assetName: string | null;
  vulnerabilityId: string;
  externalId: string;
  severity: string | null;
  status: string;
  sourceFindingCount: number;
  sourceAssetCount: number;
  findingIds: string[];
  displayIds: string[];
  maxRiskScore: number | null;
  firstSeenAt: string | null;
  dueAt: string | null;
  latestDueAt: string | null;
  slaBreached: boolean;
  tickets: string[];
  owner: CanonicalOwner | null;
};

export type FindingGroupPage = {
  items: FindingGroup[];
  page: number;
  size: number;
  total: number;
  sourceFindings: number;
  slaCanonical: boolean;
  ownershipCanonical: boolean;
};

export type CampaignCounts = {
  campaignId: string;
  sourceFindings: number;
  openSourceFindings: number;
  sourceAssets: number;
  canonicalAssets: number;
  openCanonicalGroups: number;
};
