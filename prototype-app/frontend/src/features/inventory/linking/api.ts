import { apiRequest } from '../../../api/client';
import type { CanonicalAssetDetail, LinkPreview } from './types';

const BASE = '/inventory/canonical-assets';

export const canonicalAssetsApi = {
  byAsset: (assetId: string) => apiRequest<CanonicalAssetDetail>(`${BASE}/by-asset/${encodeURIComponent(assetId)}`),
  previewUnlink: (canonicalAssetId: string, assetId: string) =>
    apiRequest<LinkPreview>(`${BASE}/link-preview?${new URLSearchParams({ action: 'UNLINK', canonicalAssetId, assetId }).toString()}`),
  unlink: (canonicalAssetId: string, assetId: string, previewToken: string, reason?: string) => {
    const params = new URLSearchParams({ previewToken });
    if (reason?.trim()) params.set('reason', reason.trim());
    return apiRequest<CanonicalAssetDetail>(
      `${BASE}/${encodeURIComponent(canonicalAssetId)}/members/${encodeURIComponent(assetId)}?${params.toString()}`,
      { method: 'DELETE' }
    );
  }
};
