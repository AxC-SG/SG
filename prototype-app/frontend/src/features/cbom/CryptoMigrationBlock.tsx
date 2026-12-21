import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api } from '../../api/client';
import { formatDate, FUNCTION_LABELS, HNDL_COPY } from './labels';
import { HndlTag, PqcStatePill } from './readiness/ReadinessParts';

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="fd3-kv-row">
      <span className="fd3-kv-key">{label}</span>
      <span className="fd3-kv-val">{children}</span>
    </div>
  );
}

/** Migration block of a crypto finding (mock screen 6): profile dates, replacement, library blockers, HNDL and campaigns. */
export function CryptoMigrationBlock({ cbomFindingId, findingId }: { cbomFindingId: string; findingId: string }) {
  const query = useQuery({
    queryKey: ['cbom', 'finding-migration', cbomFindingId, findingId],
    queryFn: () => api.getCbomFindingMigration(cbomFindingId, findingId),
    retry: false,
  });
  if (query.isPending) return <p className="loading-text">Loading migration plan…</p>;
  if (query.isError || !query.data) {
    return <div className="notice error" role="alert">The migration plan could not be loaded.</div>;
  }
  const migration = query.data;
  return (
    <div className="fd3-kv-table">
      <Row label="Profile">{migration.profileName} <span className="panel-caption">({migration.profileId})</span></Row>
      {migration.functionClass && <Row label="Function">{FUNCTION_LABELS[migration.functionClass] ?? migration.functionClass}</Row>}
      <Row label="Due">{migration.dueDate ? formatDate(migration.dueDate) : 'No profile deadline for this rule'}</Row>
      <Row label="Deprecated after">{formatDate(migration.deprecateAfter)}</Row>
      <Row label="Disallowed after">{formatDate(migration.disallowAfter)}</Row>
      <Row label="Replace with">{migration.recommendedReplacement ?? '—'}</Row>
      <Row label="Application">
        <PqcStatePill state={migration.applicationState} />{' '}
        {migration.hndlExposed && <><HndlTag exposed /> <span className="panel-caption">{HNDL_COPY}</span></>}
      </Row>
      {migration.libraryBlockers.length > 0 && (
        <Row label="Library blockers"><ul className="cbom-finding-list">{migration.libraryBlockers.map((text) => <li key={text}>{text}</li>)}</ul></Row>
      )}
      <Row label="Campaigns">
        {migration.campaigns.length === 0 ? 'Not in a migration campaign'
          : migration.campaigns.map((campaign, index) => (
            <span key={campaign.id}>{index > 0 && ', '}
              <Link to={`/vuln-repo/campaigns/${encodeURIComponent(campaign.id)}`}>{campaign.name}</Link> <span className="panel-caption">{campaign.status}</span>
            </span>
          ))}
      </Row>
    </div>
  );
}
