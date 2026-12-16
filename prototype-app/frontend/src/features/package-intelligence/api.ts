import { apiRequest } from '../../api/client';

export type VersionKey = { system: string; name: string; version: string };
export type PackageEvidence = {
  componentId: string; purl: string | null; state: string; reason: string;
  snapshotId: string | null; checkedAt: string | null; assessedSnapshotId?: string | null; assessedAt?: string | null;
  evidence: {
    provider?: string; scoringEnabled?: boolean; warnings?: string[];
    version?: { versionKey?: VersionKey; licenses?: string[]; isDeprecated?: boolean; deprecatedReason?: string;
      advisoryKeys?: { id: string }[]; attestations?: { type: string; verified?: boolean; sourceRepository?: string; commit?: string }[] };
    project?: { projectKey?: { id: string }; scorecard?: { date?: string; overallScore?: number; checks?: { name: string; score: number; reason?: string }[] } };
    projectMapping?: { relationProvenance?: string };
    requirementRows?: { name: string; requirement: string; scope: string }[];
    candidateEvidence?: { versionKey?: VersionKey; licenses?: string[]; advisoryKeys?: { id: string }[]; isDeprecated?: boolean };
    upgradeCandidates?: { versionKey?: VersionKey }[];
    upstreamGraph?: { nodes?: { versionKey?: VersionKey }[]; edges?: { fromNode: number; toNode: number }[] };
    dependencyComparison?: { importedDirect: string[]; upstreamDirect: string[]; upstreamOnly: string[]; identityComparisonComplete: boolean; scope: string };
    graphContext?: string;
  };
};
export type PackagePolicy = { enabled: boolean; publicPurlPrefixes: string[]; revision: number; automaticPublic?: boolean; excludedPurlPrefixes?: string[] };
export type PackageHealth = { installed: boolean; enabled: boolean; graphEnabled?: boolean; published?: number; jobs: { state: string; count: number }[] };
export type PackageStatus = { componentId: string; state: string; checkedAt: string | null; deprecated: boolean; provenanceAvailable: boolean; licenseDifference: boolean };
export type PlatformPackage = { id: string; system: string; name: string; version: string; snapshot_id: string | null; withdrawn: boolean | null; state: string | null; checked_at: string | null };
export const packageIntelligence = {
  catalogue: (after?: string) => apiRequest<PlatformPackage[]>(`/platform/package-intelligence/packages${after ? `?after=${encodeURIComponent(after)}` : ''}`),
  history: (id: string) => apiRequest<{ id: string; digest: string; fetched_at: string; payload: PackageEvidence['evidence'] }[]>(`/platform/package-intelligence/packages/${encodeURIComponent(id)}/history`),
  stageAdvisories: (id: string) => apiRequest<{ status: string; runId?: string; staged?: number }>(`/platform/package-intelligence/packages/${encodeURIComponent(id)}/stage-advisories`, { method: 'POST' }),
  withdraw: (id: string) => apiRequest(`/platform/package-intelligence/packages/${encodeURIComponent(id)}/withdraw`, { method: 'POST' }),
  statuses: (ids: string[]) => apiRequest<PackageStatus[]>('/package-intelligence/components/statuses', { method: 'POST', body: JSON.stringify(ids) }),
  read: async (kind: 'components' | 'software', id: string): Promise<PackageEvidence[]> => {
    const value = await apiRequest<PackageEvidence | PackageEvidence[]>(`/package-intelligence/${kind}/${encodeURIComponent(id)}`);
    return Array.isArray(value) ? value : [value];
  },
  refresh: (kind: 'components' | 'software', id: string) => apiRequest(`/package-intelligence/${kind}/${encodeURIComponent(id)}/refresh`, { method: 'POST' }),
  policy: () => apiRequest<PackagePolicy>('/package-intelligence/policy'),
  savePolicy: (policy: PackagePolicy) => apiRequest<PackagePolicy>('/package-intelligence/policy', { method: 'PUT', body: JSON.stringify(policy) }),
  health: () => apiRequest<PackageHealth>('/platform/package-intelligence'),
  settings: (enabled: boolean, graphEnabled: boolean) => apiRequest<PackageHealth>('/platform/package-intelligence/settings', { method: 'PUT', body: JSON.stringify({ enabled, graphEnabled }) }),
};

export type PackageRefreshJob = { id: string; state: 'QUEUED' | 'SUBMITTING' | 'SUBMITTED' | 'CANCELLED'; total: number; processed: number; skipped: number; failed: number; message: string };
export const packageRefresh = {
  start: (kind: 'application' | 'host' | 'bom', id: string) => apiRequest<PackageRefreshJob>(`/package-intelligence/scopes/${kind}/${encodeURIComponent(id)}/refresh`, { method: 'POST' }),
  read: (id: string) => apiRequest<PackageRefreshJob>(`/package-intelligence/refresh-jobs/${encodeURIComponent(id)}`),
  cancel: (id: string) => apiRequest(`/package-intelligence/refresh-jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST' }),
};
