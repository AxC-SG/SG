import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AsyncSection } from '../../../components/AsyncSection';
import { ConfirmDialog } from '../../../components/ConfirmDialog';
import { Pager } from '../../../components/QueueControls';
import { canonicalAssetsApi } from './api';
import { reviewKindLabel, reviewReason } from './format';
import type { LinkPreview, ReviewAsset, ReviewItem } from './types';

const PAGE_SIZE = 25;
type Decision = 'LINK' | 'KEEP_SEPARATE';

const SIGNALS: Array<{ key: keyof ReviewAsset; label: string }> = [
  { key: 'sourceSystem', label: 'Source' },
  { key: 'shortHostname', label: 'Hostname' },
  { key: 'fqdn', label: 'FQDN' },
  { key: 'cloudInstanceId', label: 'Instance ID' },
  { key: 'serialNumber', label: 'Serial' },
  { key: 'biosUuid', label: 'BIOS UUID' },
  { key: 'macAddresses', label: 'MACs' },
  { key: 'privateIps', label: 'Private IPs' }
];

function signal(asset: ReviewAsset, key: keyof ReviewAsset): string {
  const value = asset[key];
  if (Array.isArray(value)) return value.length ? value.join(', ') : '—';
  return value ? String(value) : '—';
}

/** Side-by-side evidence: one column per asset, one row per identity signal (§11.2). */
function EvidenceTable({ item }: { item: ReviewItem }) {
  return (
    <div className="table-container">
      <table className="data-table" aria-label={`Evidence for ${reviewKindLabel(item.kind)}`}>
        <thead>
          <tr>
            <th>Signal</th>
            {item.assets.map((asset) => <th key={asset.assetId}>{asset.name}</th>)}
          </tr>
        </thead>
        <tbody>
          {SIGNALS.map(({ key, label }) => (
            <tr key={key}>
              <th scope="row">{label}</th>
              {item.assets.map((asset) => <td key={asset.assetId} className="mono">{signal(asset, key)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Conflicts and suggested links that rules did not decide; administrators link or keep the assets apart. */
export function ReviewQueuePanel(): React.ReactElement {
  const queryClient = useQueryClient();
  const [page, setPage] = React.useState(0);
  const [pending, setPending] = React.useState<{ item: ReviewItem; decision: Decision; preview: LinkPreview } | null>(null);
  const [actionError, setActionError] = React.useState<string | null>(null);
  const itemsQuery = useQuery({
    queryKey: ['inventory', 'canonical-asset', 'review-items', page],
    queryFn: () => canonicalAssetsApi.reviewItems('OPEN', page, PAGE_SIZE)
  });
  const preview = useMutation({
    mutationFn: ({ item, decision }: { item: ReviewItem; decision: Decision }) =>
      canonicalAssetsApi.previewResolve(item.id, decision).then((result) => ({ item, decision, preview: result })),
    onSuccess: (result) => { setActionError(null); setPending(result); },
    onError: (error: Error) => setActionError(error.message)
  });
  const resolve = useMutation({
    mutationFn: (choice: { item: ReviewItem; decision: Decision; preview: LinkPreview }) =>
      canonicalAssetsApi.resolve(choice.item.id, choice.decision, choice.preview.previewToken),
    onSuccess: async () => {
      setPending(null);
      await queryClient.invalidateQueries({ queryKey: ['inventory', 'canonical-asset'] });
    },
    onError: (error: Error) => setActionError(error.message)
  });

  const data = itemsQuery.data;
  const state = itemsQuery.isPending ? 'pending' : itemsQuery.isError ? 'error' : data && data.items.length === 0 ? 'empty' : 'ready';
  const totalPages = data ? Math.ceil(data.total / PAGE_SIZE) : 0;

  return (
    <div className="inv-link-review">
      <p className="panel-caption">
        Groups that the rules did not link on their own: conflicting identifiers, keys shared too widely, two records from one
        source, and weak matches suggested for review. Linking pins the records together; keeping them apart stops rules from
        linking them again.
      </p>
      <AsyncSection
        state={state}
        loadingLabel="Loading review items…"
        emptyMessage="Nothing to review. New conflicts and suggestions appear here after the next linking run."
        errorMessage="Review items are unavailable right now."
        onRetry={() => void itemsQuery.refetch()}
        retryLabel="Retry review items"
        retrying={itemsQuery.isFetching}
      >
        <ul className="inv-link-review-list" aria-label="Open review items">
          {(data?.items ?? []).map((item) => (
            <li key={item.id} className="inv-link-review-item">
              <div className="inv-link-review-head">
                <span className="cvd-signal-pill">{reviewKindLabel(item.kind)}</span>
                <span>{reviewReason(item.evidence)}</span>
              </div>
              <EvidenceTable item={item} />
              <div className="inv-link-review-actions">
                {item.kind !== 'OVERSIZE' && (
                  <button type="button" className="btn btn-secondary btn-sm" disabled={preview.isPending || resolve.isPending}
                          onClick={() => preview.mutate({ item, decision: 'LINK' })}>
                    Link these assets
                  </button>
                )}
                <button type="button" className="btn btn-ghost btn-sm" disabled={preview.isPending || resolve.isPending}
                        onClick={() => preview.mutate({ item, decision: 'KEEP_SEPARATE' })}>
                  Keep separate
                </button>
              </div>
            </li>
          ))}
        </ul>
      </AsyncSection>
      {totalPages > 1 && (
        <Pager page={page} totalPages={totalPages} onPrevious={() => setPage(page - 1)} onNext={() => setPage(page + 1)}
               disabled={itemsQuery.isFetching} label="Review item pages" />
      )}
      <ConfirmDialog
        isOpen={pending !== null}
        title={pending?.decision === 'LINK' ? 'Link these assets?' : 'Keep these assets separate?'}
        message={pending?.decision === 'LINK'
          ? `${pending.preview.membersBefore} records become one asset. Rules will not separate them; an administrator can unlink later.`
          : 'Rules will not link these records to each other again.'}
        confirmLabel={pending?.decision === 'LINK' ? 'Confirm link' : 'Confirm keep separate'}
        busy={resolve.isPending}
        busyMessage="Saving…"
        onConfirm={() => { if (pending) resolve.mutate(pending); }}
        onCancel={() => setPending(null)}
      />
      {actionError && <p role="alert" className="panel-caption">{actionError}</p>}
    </div>
  );
}
