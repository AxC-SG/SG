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
  rule: 'H1' | 'H2' | 'H3' | 'MANUAL' | string;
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
