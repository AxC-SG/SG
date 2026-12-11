import { apiRequest } from '../../../api/client';
import type {
  CampaignCounts,
  CanonicalAssetDetail,
  CanonicalAssetSummary,
  CanonicalReader,
  CanonicalReaders,
  CoverageGaps,
  Exclusion,
  ExclusionKind,
  FindingGroupPage,
  LinkPreview,
  Page,
  ReviewItem
} from './types';

const BASE = '/inventory/canonical-assets';

function query(values: Record<string, string | number | boolean | null | undefined>): string {
  const params = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') params.set(key, String(value));
  });
  const text = params.toString();
  return text ? `?${text}` : '';
}

export type CanonicalListFilters = { type?: string; source?: string; hasGap?: boolean; minMembers?: number; page?: number; size?: number };

export const canonicalAssetsApi = {
  list: (filters: CanonicalListFilters) => apiRequest<Page<CanonicalAssetSummary>>(`${BASE}${query(filters)}`),
  byAsset: (assetId: string) => apiRequest<CanonicalAssetDetail>(`${BASE}/by-asset/${encodeURIComponent(assetId)}`),
  previewUnlink: (canonicalAssetId: string, assetId: string) =>
    apiRequest<LinkPreview>(`${BASE}/link-preview${query({ action: 'UNLINK', canonicalAssetId, assetId })}`),
  unlink: (canonicalAssetId: string, assetId: string, previewToken: string, reason?: string) =>
    apiRequest<CanonicalAssetDetail>(
      `${BASE}/${encodeURIComponent(canonicalAssetId)}/members/${encodeURIComponent(assetId)}${query({ previewToken, reason: reason?.trim() })}`,
      { method: 'DELETE' }
    ),
  reviewItems: (status: string, page: number, size = 25) => apiRequest<Page<ReviewItem>>(`${BASE}/review-items${query({ status, page, size })}`),
  previewResolve: (reviewItemId: string, resolution: 'LINK' | 'KEEP_SEPARATE') =>
    apiRequest<LinkPreview>(`${BASE}/link-preview${query({ action: 'RESOLVE', reviewItemId, resolution })}`),
  resolve: (reviewItemId: string, resolution: 'LINK' | 'KEEP_SEPARATE', previewToken: string) =>
    apiRequest<unknown>(`${BASE}/review-items/${encodeURIComponent(reviewItemId)}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ resolution, previewToken })
    }),
  coverageGaps: (page: number, size = 50) => apiRequest<CoverageGaps>(`${BASE}/coverage-gaps${query({ page, size })}`),
  settings: () => apiRequest<{ autoLinkPaused: boolean }>(`${BASE}/settings`),
  setPaused: (autoLinkPaused: boolean) =>
    apiRequest<{ autoLinkPaused: boolean }>(`${BASE}/settings`, { method: 'PUT', body: JSON.stringify({ autoLinkPaused }) }),
  readers: () => apiRequest<CanonicalReaders>(`${BASE}/readers`),
  setReader: (reader: CanonicalReader, enabled: boolean) =>
    apiRequest<CanonicalReaders>(`${BASE}/readers/${reader}`, { method: 'PUT', body: JSON.stringify({ enabled }) }),
  exclusions: () => apiRequest<Exclusion[]>(`${BASE}/exclusions`),
  addExclusion: (kind: ExclusionKind, value: string, reason?: string) =>
    apiRequest<Exclusion>(`${BASE}/exclusions`, { method: 'POST', body: JSON.stringify({ kind, value, reason: reason?.trim() || null }) }),
  removeExclusion: (id: string) => apiRequest<void>(`${BASE}/exclusions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  findingGroups: (filters: { status?: string; severity?: string; canonicalAssetId?: string; page?: number; size?: number }) =>
    apiRequest<FindingGroupPage>(`${BASE}/finding-groups${query(filters)}`),
  campaignCounts: (campaignId: string) => apiRequest<CampaignCounts>(`${BASE}/campaign-counts/${encodeURIComponent(campaignId)}`)
};
