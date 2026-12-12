import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { canonicalAssetsApi } from './api';
import { readerEnabled, useCanonicalReaders } from './queries';

/**
 * With the tenant's CAMPAIGNS reader on (asset dedup Phase 4), a campaign also shows how many real hosts its findings
 * are on, beside the source-record count. Renders nothing while the reader is off or the count is unavailable.
 */
export function CampaignRealHostsTile({ campaignId }: { campaignId: string }): React.ReactElement | null {
  const readersQuery = useCanonicalReaders();
  const enabled = readerEnabled(readersQuery.data, 'CAMPAIGNS');
  const countsQuery = useQuery({
    queryKey: ['inventory', 'canonical-asset', 'campaign-counts', campaignId],
    queryFn: () => canonicalAssetsApi.campaignCounts(campaignId),
    enabled
  });
  const counts = countsQuery.data;
  if (!enabled || !counts) return null;
  return (
    <div className="cd-kpi-tile">
      <strong className="cd-kpi-value">{counts.canonicalAssets}</strong>
      <span className="cd-kpi-label">Real Hosts</span>
      <span className="panel-caption">
        {counts.sourceAssets} source records · {counts.openCanonicalGroups} open host/vulnerability groups
      </span>
    </div>
  );
}
