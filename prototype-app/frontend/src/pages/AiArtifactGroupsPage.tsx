import React from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { usePageHeader } from '../app/pageHeaderState';
import { AsyncSection } from '../components/AsyncSection';
import { SegmentedControl } from '../components/SegmentedControl';
import { aiArtifactGroupsApi, type AiArtifactGroup, type AiArtifactGroupKind } from '../features/ai-security/artifactGroups';

const KINDS: Array<{ value: AiArtifactGroupKind; label: string; caption: string; empty: string }> = [
  { value: 'MCP_ENDPOINT', label: 'MCP endpoints', caption: 'Every agent and gateway target that reaches the same MCP server, across AWS and Azure.',
    empty: 'No MCP servers with an endpoint have been discovered.' },
  { value: 'MODEL', label: 'Models', caption: 'Each model with every deployment of it and the agents that use it, across regions and versions.',
    empty: 'No model deployments have been discovered.' },
  { value: 'DECLARED_RESOURCE', label: 'Declared resources', caption: 'The same model or dataset declared in several AI-BOM sources (digest or versioned identifier).',
    empty: 'No declared model or dataset has a digest or versioned identifier.' }
];

function list(value: unknown): string {
  return Array.isArray(value) && value.length ? value.join(', ') : '—';
}

function Facts({ group }: { group: AiArtifactGroup }) {
  const a = group.attributes;
  if (group.kind === 'MCP_ENDPOINT') {
    const unauthenticated = Number(a.unauthenticatedUsages ?? 0);
    return (
      <>
        <td>{group.memberCount}</td>
        <td>{list(a.providers)}</td>
        <td>{unauthenticated > 0 ? <span className="status-pill status-danger">{unauthenticated} of {group.memberCount} without auth</span> : 'All authenticated or unknown'}</td>
        <td>{String(a.exposure ?? '—').replace(/_/g, ' ').toLowerCase()}</td>
      </>
    );
  }
  if (group.kind === 'MODEL') {
    return (
      <>
        <td>{group.memberCount}</td>
        <td>{list(a.cloudProviders)}</td>
        <td>{list(a.versions)}</td>
        <td>{group.usedByCount}</td>
      </>
    );
  }
  return (
    <>
      <td>{group.memberCount}</td>
      <td>{String(a.declaringSources ?? '—')}</td>
      <td>{String(a.resourceKind ?? '—').toLowerCase()}</td>
      <td>{a.conflict ? <span className="status-pill status-danger">Linked to different deployments</span> : '—'}</td>
    </>
  );
}

const HEADERS: Record<AiArtifactGroupKind, string[]> = {
  MCP_ENDPOINT: ['Endpoint', 'Usages', 'Providers', 'Authentication', 'Exposure'],
  MODEL: ['Model', 'Deployments', 'Clouds', 'Versions', 'Agents'],
  DECLARED_RESOURCE: ['Resource', 'Declarations', 'Sources', 'Kind', 'Deployment links']
};

function Members({ id }: { id: string }) {
  const detailQuery = useQuery({ queryKey: ['ai-artifact-groups', 'detail', id], queryFn: () => aiArtifactGroupsApi.detail(id) });
  if (!detailQuery.data) return <p className="panel-caption">{detailQuery.isError ? 'Members are unavailable right now.' : 'Loading members…'}</p>;
  return (
    <ul aria-label="Group members">
      {detailQuery.data.members.map((member) => (
        <li key={`${member.memberId}-${member.role}`}>
          {member.role === 'USED_BY' && <span className="cvd-signal-pill">used by</span>}{' '}
          {member.memberKind === 'ARTIFACT'
            ? <Link to={`/inventory/ai/${encodeURIComponent(member.memberId)}`}>{member.name ?? member.memberId}</Link>
            : <Link to={`/inventory/ai/declared-resources/${encodeURIComponent(member.memberId)}`}>{member.name ?? member.memberId}</Link>}
          <span className="panel-caption"> {member.provider ?? ''} {member.nativeKind ?? ''}</span>
        </li>
      ))}
    </ul>
  );
}

/** AI Inventory → Groups: per-artifact rows stay for posture checks; these groups show what they have in common. */
export function AiArtifactGroupsPage(): React.ReactElement {
  usePageHeader({ title: 'AI artifact groups' });
  const [kind, setKind] = React.useState<AiArtifactGroupKind>('MCP_ENDPOINT');
  const [open, setOpen] = React.useState<string | null>(null);
  const groupsQuery = useQuery({ queryKey: ['ai-artifact-groups', kind], queryFn: () => aiArtifactGroupsApi.list(kind) });
  const meta = KINDS.find((entry) => entry.value === kind) ?? KINDS[0];
  const groups = groupsQuery.data ?? [];
  const state = groupsQuery.isPending ? 'pending' : groupsQuery.isError ? 'error' : groups.length === 0 ? 'empty' : 'ready';
  return (
    <section className="panel ui2-inventory-family">
      <div className="panel-header">
        <div>
          <span className="panel-caption">{meta.caption}</span>
        </div>
      </div>
      <SegmentedControl options={KINDS.map(({ value, label }) => ({ value, label }))} value={kind}
                        onChange={(value) => { setKind(value); setOpen(null); }} ariaLabel="Group kind" />
      <AsyncSection
        state={state}
        loadingLabel="Loading groups…"
        emptyMessage={meta.empty}
        errorMessage="AI artifact groups are unavailable right now."
        onRetry={() => void groupsQuery.refetch()}
        retryLabel="Retry AI artifact groups"
        retrying={groupsQuery.isFetching}
      >
        <div className="table-container">
          <table className="data-table">
            <thead><tr>{HEADERS[kind].map((header) => <th key={header}>{header}</th>)}</tr></thead>
            <tbody>
              {groups.map((group) => (
                <React.Fragment key={group.id}>
                  <tr>
                    <td>
                      <strong>{group.displayName}</strong>{' '}
                      <button type="button" className="btn btn-secondary btn-inline" aria-expanded={open === group.id}
                              aria-label={`Members of ${group.displayName}`}
                              onClick={() => setOpen((current) => current === group.id ? null : group.id)}>
                        {open === group.id ? 'Hide' : 'Members'}
                      </button>
                    </td>
                    <Facts group={group} />
                  </tr>
                  {open === group.id && <tr><td colSpan={5}><Members id={group.id} /></td></tr>}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      </AsyncSection>
    </section>
  );
}
