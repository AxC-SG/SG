import React from 'react';
import { useQueries } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { AsyncSection } from '../../components/AsyncSection';
import { formatTimestamp } from '../../lib/time';
import { fixIntelligenceApi } from './api';
import { fixTypeLabel, providerLabel, severityClass, titleCase } from './format';

type Props = {
  cveId?: string | null;
  cveIds?: string[];
  assetId?: string | null;
  embedded?: boolean;
  enabled?: boolean;
};

/**
 * Patches, workarounds and controls that apply to a CVE and/or an asset, with the asset's
 * deployment state. Context only: nothing here changes a finding's status.
 */
export function FixContextPanel({ cveId, cveIds, assetId, embedded = false, enabled = true }: Props): React.ReactElement | null {
  const ids = cveIds ? [...new Set(cveIds)].sort() : cveId ? [cveId] : assetId ? [null] : [];
  const batches: Array<Array<string | null>> = [];
  for (let i = 0; i < ids.length; i += 100) batches.push(ids.slice(i, i + 100));
  const queries = useQueries({ queries: batches.map(batch => ({
    queryKey: ['fix-intelligence', 'context', batch, assetId ?? null],
    queryFn: () => batch.length > 1
      ? fixIntelligenceApi.contextBatch({ cveIds: batch.filter((id): id is string => id !== null), assetId })
      : fixIntelligenceApi.context({ cveId: batch[0], assetId }),
    enabled,
    staleTime: 60_000,
  })) });
  if (!ids.length) return null;
  const fixes = [...new Map(queries.flatMap(query => query.data?.fixes ?? []).map(fix => [fix.fixId, fix])).values()];
  const pending = queries.some(query => query.isPending);
  const failed = queries.some(query => query.isError);
  if (embedded && !pending && !failed && fixes.length === 0) return null;
  const content = <>
      <AsyncSection
        state={fixes.length ? 'ready' : pending ? 'pending' : failed ? 'error' : 'empty'}
        loadingLabel="Loading fixes…"
        emptyMessage={`No patch, workaround or compensating control is recorded for this ${cveIds ? 'finding’s CVEs' : assetId && !cveId ? 'asset' : 'CVE'}.`}
        errorMessage="Fix Intelligence is unavailable right now."
        refreshError={failed && fixes.length ? 'Some remediation options could not be loaded; showing available fixes.' : undefined}
        onRetry={() => void Promise.all(queries.map(query => query.refetch()))}
        retryLabel="Retry remediation options"
        retrying={queries.some(query => query.isFetching)}
      >
        <ul>
          {fixes.map((fix) => (
            <li key={fix.fixId}>
              <span className={severityClass(fix.severity)}>{fix.severity ? titleCase(fix.severity) : 'Unrated'}</span>
              <Link to={`/fix-intelligence/details/${encodeURIComponent(fix.fixId)}`}>{fix.title}</Link>
              <span className="muted">{fixTypeLabel(fix.fixType)} · {fix.displayId}</span>
              {fix.status !== 'ACTIVE' && <span className="fi-status-tag">{titleCase(fix.status)}</span>}
              {fix.assetStatus && (
                <span className="status-pill" title={fix.assetProvider ? `Reported by ${providerLabel(fix.assetProvider)}` : undefined}>
                  {titleCase(fix.assetStatus)}
                  {fix.assetStatus === 'SCHEDULED' && fix.scheduledAt && ` · ${formatTimestamp(fix.scheduledAt)}`}
                  {fix.assetStatus === 'INSTALLED' && fix.installedAt && ` · ${formatTimestamp(fix.installedAt)}`}
                </span>
              )}
              {!assetId && fix.coveragePercent != null && <span className="muted">{fix.coveragePercent}% deployed</span>}
            </li>
          ))}
        </ul>
      </AsyncSection>
      <p className="panel-caption">Fix status is shown for context and does not change finding status.</p>
  </>;
  return embedded ? content : <section className="panel fi-context ui2-fix-family" aria-label="Remediation options"><h2>Remediation options</h2>{content}</section>;
}
