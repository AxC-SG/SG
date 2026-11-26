import React from 'react';
import { useInfiniteQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type { CampaignException, CampaignMember } from './types';

const PAGE_SIZE = 50;

/**
 * Requests a campaign exception for one member finding (Phase 0B §4.7). The finding is chosen from the campaign's
 * members, never typed as a display ID. The exception stays inside the campaign and does not change the finding.
 */
export function CampaignExceptionForm({ campaignId, onCreated }: { campaignId: string; onCreated: (exception: CampaignException) => void }) {
  const client = useQueryClient();
  const [findingId, setFindingId] = React.useState('');
  const [title, setTitle] = React.useState('');
  const [reason, setReason] = React.useState('');
  const [decisionDueAt, setDecisionDueAt] = React.useState('');
  const [expiresAt, setExpiresAt] = React.useState('');
  const [searchInput, setSearchInput] = React.useState('');
  const [search, setSearch] = React.useState('');
  const [chosen, setChosen] = React.useState<CampaignMember | null>(null);
  React.useEffect(() => {
    const timer = window.setTimeout(() => setSearch(searchInput.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);
  const members = useInfiniteQuery({
    queryKey: ['campaign-exception-members', campaignId, search],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => api.listCampaignMembers(campaignId, { limit: PAGE_SIZE, cursor: pageParam, ...(search ? { q: search } : {}) }),
    getNextPageParam: (last) => last.nextCursor ?? undefined,
  });
  const create = useMutation({
    mutationFn: () => api.addCampaignException(campaignId, {
      findingId, title: title.trim(), reason: reason.trim(), decisionDueAt: decisionDueAt ? new Date(decisionDueAt).toISOString() : null,
      expiresAt: expiresAt ? new Date(`${expiresAt}T23:59:59`).toISOString() : null,
    }),
    onSuccess: (exception) => {
      setFindingId(''); setChosen(null); setTitle(''); setReason(''); setDecisionDueAt(''); setExpiresAt('');
      void client.invalidateQueries({ queryKey: ['campaign-members', campaignId] });
      onCreated(exception);
    },
  });
  const loaded = members.data?.pages.flatMap((page) => page.items) ?? [];
  // Keep the chosen member selectable after a new search no longer lists it.
  const items = chosen && !loaded.some((member) => member.findingId === chosen.findingId) ? [chosen, ...loaded] : loaded;
  const [tomorrow] = React.useState(() => new Date(Date.now() + 86_400_000).toISOString().slice(0, 10));

  return (
    <form
      className="panel"
      aria-label="Request campaign exception"
      onSubmit={(event) => { event.preventDefault(); create.mutate(); }}
    >
      <h3>Request an exception</h3>
      <p className="panel-caption">Campaign-only exception, does not change the finding. To suppress or accept the risk on the finding itself, use the finding's own exception action.</p>
      {members.isError && <div className="notice error" role="alert">Campaign members could not be loaded.</div>}
      <label>
        <span>Search members</span>
        <input type="search" value={searchInput} placeholder="Finding ID, title, asset or package" onChange={(event) => setSearchInput(event.target.value)} />
      </label>
      <label>
        <span>Member finding</span>
        <select
          required
          value={findingId}
          onChange={(event) => { setFindingId(event.target.value); setChosen(items.find((member) => member.findingId === event.target.value) ?? null); }}
          disabled={members.isPending}
        >
          <option value="">Choose a member finding</option>
          {items.map((member) => <option key={member.findingId} value={member.findingId}>{member.displayId}{member.title ? ` · ${member.title}` : ''}</option>)}
        </select>
      </label>
      {members.hasNextPage && (
        <button type="button" className="btn" onClick={() => void members.fetchNextPage()} disabled={members.isFetchingNextPage}>
          {members.isFetchingNextPage ? 'Loading…' : 'Load more'}
        </button>
      )}
      <label><span>Title</span><input required value={title} onChange={(event) => setTitle(event.target.value)} /></label>
      <label><span>Reason</span><textarea required value={reason} onChange={(event) => setReason(event.target.value)} /></label>
      <label><span>Decision due (optional)</span><input type="date" value={decisionDueAt} onChange={(event) => setDecisionDueAt(event.target.value)} /></label>
      <label><span>Expires (optional)</span><input type="date" min={tomorrow} value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} /></label>
      {create.isError && <div className="notice error" role="alert">{create.error instanceof Error ? create.error.message : 'The exception could not be requested.'}</div>}
      <button type="submit" className="btn btn-primary" disabled={create.isPending || findingId === '' || title.trim() === '' || reason.trim() === ''}>
        {create.isPending ? 'Requesting…' : 'Request exception'}
      </button>
    </form>
  );
}
