import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ApiError } from '../../../api/client';
import { AsyncSection } from '../../../components/AsyncSection';
import { ConfirmDialog } from '../../../components/ConfirmDialog';
import { useActor } from '../../auth/context';
import { canManageInventorySources } from '../../auth/roles';
import { canonicalAssetsApi } from './api';
import { CanonicalOwnerLine } from './CanonicalOwnerLine';
import { linkReasons } from './format';
import type { CanonicalAssetDetail, CanonicalAssetMember, LinkPreview } from './types';

const queryKey = (assetId: string) => ['inventory', 'canonical-asset', 'by-asset', assetId];

/**
 * The other tools that report this host, and why they were linked (asset dedup requirements §11.2). Administrators can
 * unlink a source after a preview; counts elsewhere still use per-source assets until readers switch over.
 */
export function LinkedSourcesPanel({ assetId }: { assetId: string }): React.ReactElement {
  const queryClient = useQueryClient();
  const actor = useActor();
  const canEdit = canManageInventorySources(actor);
  const [pending, setPending] = React.useState<{ member: CanonicalAssetMember; preview: LinkPreview } | null>(null);
  const [actionError, setActionError] = React.useState<string | null>(null);

  // A 404 means the host has not been evaluated yet: a state, not a failure.
  const detailQuery = useQuery({
    queryKey: queryKey(assetId),
    queryFn: () => canonicalAssetsApi.byAsset(assetId).catch((error: unknown) => {
      if (error instanceof ApiError && error.status === 404) return null;
      throw error;
    })
  });
  const notLinkedYet = detailQuery.data === null;

  const preview = useMutation({
    mutationFn: ({ detail, member }: { detail: CanonicalAssetDetail; member: CanonicalAssetMember }) =>
      canonicalAssetsApi.previewUnlink(detail.summary.id, member.assetId).then((result) => ({ member, preview: result })),
    onSuccess: (result) => { setActionError(null); setPending(result); },
    onError: (error: Error) => setActionError(error.message)
  });
  const unlink = useMutation({
    mutationFn: ({ canonicalId, member, token }: { canonicalId: string; member: CanonicalAssetMember; token: string }) =>
      canonicalAssetsApi.unlink(canonicalId, member.assetId, token, 'Unlinked from host detail'),
    onSuccess: async () => {
      setPending(null);
      await queryClient.invalidateQueries({ queryKey: ['inventory', 'canonical-asset'] });
    },
    onError: (error: Error) => setActionError(error.message)
  });

  const detail = detailQuery.data ?? null;
  const state = detail ? (detail.members.length > 1 ? 'ready' : 'empty')
    : notLinkedYet ? 'empty' : detailQuery.isError ? 'error' : 'pending';

  return (
    <section className="panel inv-linked-sources" aria-label="Linked sources">
      <h2>Linked sources</h2>
      <AsyncSection
        state={state}
        loadingLabel="Loading linked sources…"
        emptyMessage={notLinkedYet
          ? 'This host has not been evaluated for linking yet.'
          : 'No other tool reports this host on a linking identifier (cloud instance ID, serial, BIOS UUID, or hostname with a MAC or IP).'}
        errorMessage="Linked sources are unavailable right now."
        onRetry={() => void detailQuery.refetch()}
        retryLabel="Retry linked sources"
        retrying={detailQuery.isFetching}
      >
        {detail && (
          <>
            <p className="panel-caption">
              {detail.summary.displayName} is reported by {detail.members.length} sources: {detail.summary.sources.join(', ')}.
            </p>
            <CanonicalOwnerLine canonicalAssetId={detail.summary.id} />
            <ul aria-label="Linked source assets">
              {detail.members.map((member) => (
                <li key={member.assetId}>
                  <span className="cvd-signal-pill">{member.sourceSystem ?? 'unknown'}</span>{' '}
                  <span>{member.name}</span>{' '}
                  <span className="panel-caption mono">{member.identifier}</span>
                  {member.assetId === assetId && <span className="panel-caption"> (this record)</span>}
                  <div className="inv-linked-reason">{linkReasons(member, detail.edges).join(' · ') || 'Linked through another member'}</div>
                  {canEdit && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      disabled={preview.isPending || unlink.isPending}
                      onClick={() => preview.mutate({ detail, member })}
                    >
                      Unlink {member.name}
                    </button>
                  )}
                </li>
              ))}
            </ul>
            <ConfirmDialog
              isOpen={pending !== null}
              title={pending ? `Unlink ${pending.member.name}?` : 'Unlink source?'}
              message={pending ? `It becomes its own host and will not be linked to these sources again automatically. ${
                pending.preview.membersAfter} source${pending.preview.membersAfter === 1 ? '' : 's'} stay linked.` : ''}
              confirmLabel="Confirm unlink"
              busy={unlink.isPending}
              busyMessage="Unlinking…"
              onConfirm={() => {
                if (pending) unlink.mutate({ canonicalId: detail.summary.id, member: pending.member, token: pending.preview.previewToken });
              }}
              onCancel={() => setPending(null)}
            />
          </>
        )}
      </AsyncSection>
      {actionError && <p role="alert" className="panel-caption">{actionError}</p>}
    </section>
  );
}
