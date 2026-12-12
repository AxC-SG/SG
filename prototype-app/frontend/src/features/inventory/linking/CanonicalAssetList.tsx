import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { pathForInventoryHostAsset } from '../../../app/routes';
import { AsyncSection } from '../../../components/AsyncSection';
import { Pager, ResultScope } from '../../../components/QueueControls';
import { canonicalAssetsApi, type CanonicalListFilters } from './api';
import type { CanonicalAssetSummary } from './types';

const PAGE_SIZE = 50;
const GAP_LABEL: Record<string, string> = { MISSING_CMDB: 'Not in CMDB', MISSING_PATCH_TOOL: 'No patch tool' };

function AssetName({ asset }: { asset: CanonicalAssetSummary }) {
  if (asset.assetType === 'HOST' && asset.primaryAssetId) {
    return <Link to={pathForInventoryHostAsset(asset.primaryAssetId)}>{asset.displayName}</Link>;
  }
  return <strong>{asset.displayName}</strong>;
}

/** Canonical assets: one row per real host, image or repository, with the sources that report it. */
export function CanonicalAssetList({ filters, caption, emptyMessage }: {
  filters: Omit<CanonicalListFilters, 'page' | 'size'>;
  caption?: string;
  emptyMessage: string;
}): React.ReactElement {
  const [page, setPage] = React.useState(0);
  const listQuery = useQuery({
    queryKey: ['inventory', 'canonical-asset', 'list', filters, page],
    queryFn: () => canonicalAssetsApi.list({ ...filters, page, size: PAGE_SIZE })
  });
  const data = listQuery.data;
  const state = listQuery.isPending ? 'pending' : listQuery.isError ? 'error' : data && data.items.length === 0 ? 'empty' : 'ready';
  const totalPages = data ? Math.ceil(data.total / PAGE_SIZE) : 0;
  const showType = !filters.type;

  return (
    <div className="inv-canonical-list">
      {caption && <p className="panel-caption">{caption}</p>}
      {state !== 'ready' ? (
        <AsyncSection
          state={state}
          loadingLabel="Loading linked assets…"
          emptyMessage={emptyMessage}
          errorMessage="Linked assets are unavailable right now."
          onRetry={() => void listQuery.refetch()}
          retryLabel="Retry linked assets"
          retrying={listQuery.isFetching}
        />
      ) : (
        <>
          {data && <ResultScope offset={page * PAGE_SIZE} count={data.items.length} total={data.total} noun="asset" filtered={false} />}
          <div className="table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  {showType && <th>Type</th>}
                  <th>Source records</th>
                  <th>Reported by</th>
                  <th>Coverage gaps</th>
                </tr>
              </thead>
              <tbody>
                {(data?.items ?? []).map((asset) => (
                  <tr key={asset.id}>
                    <td><AssetName asset={asset} /></td>
                    {showType && <td>{asset.assetType.replace('_', ' ').toLowerCase()}</td>}
                    <td>{asset.memberCount}</td>
                    <td>
                      {asset.sources.length === 0 ? '—' : asset.sources.map((source) => (
                        <span key={source} className="cvd-signal-pill">{source}</span>
                      ))}
                    </td>
                    <td>{asset.assetType !== 'HOST' || asset.gaps.length === 0 ? '—' : asset.gaps.map((gap) => GAP_LABEL[gap] ?? gap).join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {totalPages > 1 && (
        <Pager page={page} totalPages={totalPages} onPrevious={() => setPage(page - 1)} onNext={() => setPage(page + 1)}
               disabled={listQuery.isFetching} label="Linked asset pages" />
      )}
    </div>
  );
}
