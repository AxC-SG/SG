import { AiOwnerTeamCell } from '../features/ai-security/AiOwnershipCells';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import React from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api } from '../api/client';
import { usePageHeader } from '../app/pageHeaderState';
import { AsyncSection } from '../components/AsyncSection';
import { useActor } from '../features/auth/context';
import { FalsePositiveDialog } from '../features/findings/FalsePositiveDialog';
import { ExceptionRequestDialog } from '../features/findings/ExceptionRequestDialog';
import { EXCEPTION_REQUEST_REQUIRED_MESSAGE, isExceptionRequestRequired } from '../features/findings/exceptionPolicy';
import type { AiGridExposureSummary } from '../features/ai-security/types';

function readableJson(value: string): string {
  try { return JSON.stringify(JSON.parse(value), null, 2); } catch { return value; }
}

function ExposureDetail({ exposureId }: { exposureId: string }) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const actor = useActor();
  const detail = useQuery({
    queryKey: ['ai-grid-exposure', exposureId],
    queryFn: () => api.getAiGridExposure(exposureId),
  });
  usePageHeader(detail.data ? { title: detail.data.exposure.title } : null);
  const disposition = useMutation({
    mutationFn: (value: string) => api.dispositionAiGridExposure(exposureId, value, 'Analyst review'),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['ai-grid-exposures'] }),
        queryClient.invalidateQueries({ queryKey: ['ai-grid-exposure', exposureId] }),
      ]);
    },
  });
  const [requestOpen, setRequestOpen] = React.useState(false);
  const [fpOpen, setFpOpen] = React.useState(false);
  const [fpReason, setFpReason] = React.useState('');
  const falsePositive = useMutation({
    mutationFn: ({ findingId, reason }: { findingId: string; reason: string }) => api.updateFindingWorkflow(findingId, {
      status: 'SUPPRESSED',
      exceptionType: 'FALSE_POSITIVE',
      suppressionReason: reason,
      actor: actor?.principal,
    }),
    onError: () => setFpOpen(false),
    onSuccess: async () => {
      setFpOpen(false);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['ai-grid-exposures'] }),
        queryClient.invalidateQueries({ queryKey: ['ai-grid-exposure', exposureId] }),
        queryClient.invalidateQueries({ queryKey: ['ai-security-findings'] }),
      ]);
    },
  });
  if (detail.isPending || detail.isError || !detail.data) {
    return (
      <section className="panel">
        <AsyncSection
          state={detail.isPending ? 'pending' : 'error'}
          loadingLabel="Loading exposure…"
          errorMessage="Exposure could not be loaded."
          onRetry={() => void detail.refetch()}
          retrying={detail.isFetching}
        />
      </section>
    );
  }
  const { exposure: summary, observations, associations } = detail.data;
  return (
    <section className="ai-security-page ai-exposure-detail ui2-findings-family">
      <button type="button" className="btn btn-secondary" onClick={() => navigate('/findings/ai/exposures')}>← All exposures</button>
      <header className="ai-security-hero findings">
        <div><span className="ai-security-kicker">{summary.correlationId} · v{summary.correlationVersion}</span>
          <p>{summary.impact}</p></div>
        <span className={`severity-badge ${summary.severity.toLowerCase()}`}>{summary.severity}</span>
        <span className="status-pill">{summary.state.replace(/_/g, ' ')}</span>
      </header>
      <div className="ai-exposure-grid">
        <article className="panel"><h3>Root cause</h3><p>{summary.rootCause}</p><p className="mono">{summary.rootCauseArtifactId}</p></article>
        <article className="panel"><h3>Recommended breakpoint</h3><p>{summary.breakpoint}</p></article>
        <article className="panel"><h3>Confidence</h3><p>{Math.round(summary.confidence * 100)}% · {summary.confidenceMethod}</p>
          <p>Validating evidence is time-bound and producer-calibrated.</p></article>
      </div>
      <section className="panel"><h3>Path and evidence history</h3>{observations.map((observation) => (
        <details key={observation.id}><summary>{observation.state.replace(/_/g, ' ')} · {new Date(observation.observedAt).toLocaleString()}</summary>
          <p>Valid {new Date(observation.validFrom).toLocaleString()} → {observation.validUntil ? new Date(observation.validUntil).toLocaleString() : 'open'}</p>
          <pre>{readableJson(observation.pathJson)}</pre><pre>{readableJson(observation.evidenceJson)}</pre>
        </details>))}</section>
      <section className="panel"><h3>Affected subjects</h3><ul>{associations.map((item, index) => (
        <li key={`${item.role}-${item.systemId ?? item.artifactId}-${index}`}>{item.role}: <span className="mono">{item.systemId ?? item.artifactId}</span></li>
      ))}</ul></section>
      {disposition.isError && <div className="notice error" role="alert">The exposure disposition could not be saved. Try again.</div>}
      {falsePositive.isError && isExceptionRequestRequired(falsePositive.error) && (
        <div className="notice" role="alert">
          {EXCEPTION_REQUEST_REQUIRED_MESSAGE}{' '}
          <button type="button" className="btn btn-secondary" onClick={() => setRequestOpen(true)}>Request exception</button>
        </div>
      )}
      {falsePositive.isError && !isExceptionRequestRequired(falsePositive.error) && <div className="notice error" role="alert">The false positive could not be saved. Try again.</div>}
      {requestOpen && summary.findingId && (
        <ExceptionRequestDialog findingId={summary.findingId} type="FALSE_POSITIVE" initialReason={fpReason}
          onClose={() => setRequestOpen(false)} />
      )}
      {falsePositive.isSuccess && <div className="notice success" role="status">Exposure marked as a false positive.</div>}
      <div className="button-row"><button type="button" className="btn btn-primary" disabled={disposition.isPending} onClick={() => disposition.mutate('ACCEPTED')}>Accept exposure</button>
        {summary.findingId ? <button type="button" className="btn btn-secondary" disabled={falsePositive.isPending}
          onClick={() => setFpOpen(true)}>Mark false positive</button> : null}
      {fpOpen && (
        <FalsePositiveDialog busy={falsePositive.isPending} onClose={() => setFpOpen(false)}
          onSubmit={(reason) => { setFpReason(reason); falsePositive.mutate({ findingId: summary.findingId!, reason }); }} />
      )}</div>
    </section>
  );
}

export function AiExposuresPage() {
  const { exposureId } = useParams<{ exposureId?: string }>();
  usePageHeader(exposureId ? null : { title: 'AI Exposures' });
  const [cursor, setCursor] = React.useState<string | undefined>();
  const exposures = useQuery({ queryKey: ['ai-grid-exposures', cursor], queryFn: () => api.listAiGridExposures(cursor) });
  const priorities = useQuery({ queryKey: ['ai-exposure-priorities'], queryFn: api.listAiExposurePriorities });
  if (exposureId) return <ExposureDetail exposureId={exposureId} />;
  const items: AiGridExposureSummary[] = exposures.data?.items ?? [];
  return <section className="ai-security-page ui2-findings-family"><header className="ai-security-hero findings"><div>
    <span className="ai-security-kicker">Cross-system paths backed by temporal evidence</span>
    <p>Hypotheses remain separate until trusted evidence validates the complete path.</p></div></header>
    {exposures.isPending || (exposures.isError && !exposures.data) ? <section className="panel"><AsyncSection
      state={exposures.isPending ? 'pending' : 'error'}
      loadingLabel="Loading exposures…"
      errorMessage="Exposures could not be loaded."
      onRetry={() => void exposures.refetch()}
      retryLabel="Retry exposures"
      retrying={exposures.isFetching}
    /></section> :
      <section className="panel ai-security-table-panel"><table className="data-table"><thead><tr><th>Exposure</th><th>Priority</th><th>State</th><th>Owner</th><th>Confidence</th><th>Systems</th><th>Observed</th></tr></thead><tbody>
        {items.map((item) => {
          const priority = priorities.data?.find((candidate) => candidate.id === item.id);
          return <tr key={item.id}>
          <td><span className={`severity-badge ${item.severity.toLowerCase()}`}>{item.severity}</span><Link to={`/findings/ai/exposures/${encodeURIComponent(item.id)}`}><strong>{item.title}</strong></Link><small>{item.correlationId}</small></td>
          <td>{priority ? <><strong>{priority.priority}</strong><small>{priority.severityPoints}+{priority.confidencePoints}+{priority.publicExposurePoints}+{priority.criticalityPoints}+{priority.recencyPoints}</small></> : '—'}</td>
          <td><span className="status-pill ai-exposure-state">{item.state.replace(/_/g, ' ')}</span></td><td>{priority ? <AiOwnerTeamCell ownership={priority.ownership} /> : '—'}</td><td>{Math.round(item.confidence * 100)}%</td><td>{item.affectedSystems}</td><td>{new Date(item.lastObservedAt).toLocaleString()}</td>
        </tr>;
        })}</tbody></table>{items.length === 0 ? <div className="empty-state"><p>No exposure paths observed.</p></div> : null}
        {exposures.data?.nextCursor ? <button type="button" className="btn btn-secondary" onClick={() => setCursor(exposures.data?.nextCursor ?? undefined)}>Next page</button> : null}</section>}
  </section>;
}
