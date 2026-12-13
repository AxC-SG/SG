import { apiRequest } from '../../api/client';

/** Deterministic groups of AI artifacts (asset dedup §17): MCP endpoints, declared-resource groups, model roll-ups. */
export type AiArtifactGroupKind = 'MCP_ENDPOINT' | 'DECLARED_RESOURCE' | 'MODEL';

export type AiArtifactGroup = {
  id: string;
  kind: AiArtifactGroupKind;
  key: string;
  displayName: string;
  attributes: Record<string, unknown>;
  memberCount: number;
  usedByCount: number;
  updatedAt: string;
};

export type AiArtifactGroupMember = {
  memberKind: 'ARTIFACT' | 'DECLARED_RESOURCE';
  memberId: string;
  role: 'MEMBER' | 'USED_BY';
  name: string | null;
  provider: string | null;
  nativeKind: string | null;
  attributes: Record<string, unknown>;
};

export type AiArtifactGroupDetail = { group: AiArtifactGroup; members: AiArtifactGroupMember[] };

export const aiArtifactGroupsApi = {
  list: (kind: AiArtifactGroupKind) =>
    apiRequest<AiArtifactGroup[]>(`/ai-security/artifact-groups?kind=${encodeURIComponent(kind)}`),
  detail: (id: string) => apiRequest<AiArtifactGroupDetail>(`/ai-security/artifact-groups/${encodeURIComponent(id)}`)
};
