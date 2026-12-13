import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { AsyncSection } from '../../../components/AsyncSection';
import { canonicalAssetsApi } from './api';
import { CanonicalAssetList } from './CanonicalAssetList';

/** Real hosts that a source class does not report (§3.2): not in the CMDB, or not managed by a patch tool. */
export function CoverageGapsPanel(): React.ReactElement {
  const totalsQuery = useQuery({ queryKey: ['inventory', 'canonical-asset', 'coverage-gaps'], queryFn: () => canonicalAssetsApi.coverageGaps(0, 1) });
  const totals = totalsQuery.data;
  return (
    <div className="inv-coverage-gaps">
      <AsyncSection
        state={totalsQuery.isPending ? 'pending' : totalsQuery.isError ? 'error' : 'ready'}
        loadingLabel="Loading coverage…"
        errorMessage="Coverage gaps are unavailable right now."
        onRetry={() => void totalsQuery.refetch()}
        retryLabel="Retry coverage gaps"
        retrying={totalsQuery.isFetching}
      >
        {totals && (
          <dl className="inv-coverage-totals" aria-label="Coverage totals">
            <div><dt>Real hosts</dt><dd>{totals.canonicalAssets.toLocaleString()}</dd></div>
            <div><dt>Not in the CMDB</dt><dd>{totals.missingCmdb.toLocaleString()}</dd></div>
            <div><dt>No patch tool</dt><dd>{totals.missingPatchTool.toLocaleString()}</dd></div>
          </dl>
        )}
      </AsyncSection>
      <CanonicalAssetList
        filters={{ type: 'HOST', hasGap: true }}
        emptyMessage="Every host is in the CMDB and managed by a patch tool."
      />
    </div>
  );
}
