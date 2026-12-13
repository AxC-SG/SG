import { AiOwnerTeamCell } from '../features/ai-security/AiOwnershipCells';
import { useQuery } from '@tanstack/react-query';
import React from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { api } from '../api/client';
import { MaliciousBadge } from '../features/findings/MaliciousBadge';
import { aiSoftwareClassLabel } from '../features/findings/malicious';
import { AsyncSection } from '../components/AsyncSection';
import { pathForAiFindingDetail, pathForAiFindings, pathForFindingDetail, pathForInventoryAiAsset } from '../app/routes';
import { timeAgo } from '../lib/time';
import type { AiProvider } from '../features/ai-security/types';

type AiFindingsTab = 'violations' | 'vulnerabilities' | 'health';

function AiFindingsTabBar({ tab }: { tab: AiFindingsTab }) {
  const navigate = useNavigate();
  return (
    <div className="fd3-tab-bar">
      <button
        className={`fd3-tab${tab === 'violations' ? ' fd3-tab--active' : ''}`}
        onClick={() => navigate(pathForAiFindings('violations'))}
      >
        Policy Violations
      </button>
      <button
        className={`fd3-tab${tab === 'vulnerabilities' ? ' fd3-tab--active' : ''}`}
        onClick={() => navigate(pathForAiFindings('vulnerabilities'))}
      >
        Software Vulnerabilities
      </button>
      <button
        className={`fd3-tab${tab === 'health' ? ' fd3-tab--active' : ''}`}
        onClick={() => navigate(`${pathForAiFindings('violations')}?view=health`)}
      >
        Resource Health
      </button>
    </div>
  );
}

function SoftwareVulnerabilitiesTab() {
  const navigate = useNavigate();
  const location = useLocation();
  const [status, setStatus] = React.useState<'OPEN' | 'RESOLVED' | ''>('OPEN');
  const findingsQuery = useQuery({
    // AI software: a declared AI-BOM resource is affected, or the component is in the curated AI software catalogue.
    // The scope is served by cursor paging only, hence limit rather than size.
    queryKey: ['ai-software-vulnerability-findings', status],
    queryFn: () => api.listFindings({
      findingKind: ['VULNERABILITY'],
      aiSoftware: true,
      status: status ? [status] : undefined,
      limit: 100,
    }),
  });
  const items = findingsQuery.data?.items ?? [];

  return (
    <>
      <section className="ai-security-hero findings">
        <div>
          <span className="ai-security-kicker">Known flaws in the software that runs your AI</span>
          <h2>Software Vulnerabilities</h2>
          <p>Vulnerability and malicious-package findings on AI gateways, model serving, frameworks, vector databases, MCP servers and coding agents, and on dependencies of declared AI-BOM resources.</p>
        </div>
        <select value={status} onChange={(event) => setStatus(event.target.value as 'OPEN' | 'RESOLVED' | '')} aria-label="Finding status">
          <option value="OPEN">Open</option>
          <option value="RESOLVED">Resolved</option>
          <option value="">All states</option>
        </select>
      </section>

      {!findingsQuery.data ? (
        <section className="panel">
          <AsyncSection
            state={findingsQuery.isError ? 'error' : 'pending'}
            loadingLabel="Loading software vulnerabilities…"
            errorMessage="Software vulnerabilities could not be loaded."
            onRetry={() => void findingsQuery.refetch()}
            retryLabel="Retry software vulnerabilities"
            retrying={findingsQuery.isFetching}
          />
        </section>
      ) : items.length === 0 ? (
        <section className="ai-security-empty">
          <div className="ai-security-empty-mark clean">0</div>
          <h3>No matching software vulnerabilities</h3>
          <p>Findings appear here once AI software in your inventory, or a dependency of a declared AI resource, has a vulnerability finding.</p>
        </section>
      ) : (
        <section className="panel ai-security-table-panel">
          <table className="data-table">
            <thead><tr><th>Finding</th><th>Package</th><th>AI software</th><th>Affected AI resource</th><th>Status</th><th>Observed</th></tr></thead>
            <tbody>
              {items.map((finding) => (
                <tr key={finding.id} onClick={() => navigate(pathForFindingDetail(finding.displayId || finding.id, `${location.pathname}${location.search}`), { state: { finding } })}>
                  <td><span className={`severity-badge ${finding.severity.toLowerCase()}`}>{finding.severity}</span>{finding.malicious && <MaliciousBadge />}<strong>{finding.displayId}</strong></td>
                  <td>{finding.packageName}<small>{finding.packageVersion}</small></td>
                  <td>{aiSoftwareClassLabel(finding.aiSoftwareClass) ?? '—'}</td>
                  <td>{(finding.affectedAiResources ?? []).map((resource) => resource.name).join(', ') || '—'}</td>
                  <td><span className="status-pill">{finding.status.replace(/_/g, ' ')}</span></td>
                  <td>{timeAgo(finding.lastObservedAt) ?? 'Unknown'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </>
  );
}

function ResourceHealthTab() {
  const healthQuery = useQuery({ queryKey: ['ai-health-problems'], queryFn: api.listAiHealthProblems });
  const items = healthQuery.data ?? [];
  return (
    <>
      <section className="ai-security-hero findings">
        <div>
          <span className="ai-security-kicker">Not security findings</span>
          <h2>Resource Health</h2>
          <p>AI resources that failed or are not available.</p>
        </div>
      </section>
      <section className="panel ai-security-table-panel">
        <AsyncSection
          state={!healthQuery.data ? (healthQuery.isError ? 'error' : 'pending') : items.length === 0 ? 'empty' : 'ready'}
          loadingLabel="Loading resource health…"
          emptyMessage="No resource health problems were found in the latest results."
          errorMessage="Resource health could not be loaded."
          refreshError={healthQuery.isError && healthQuery.data ? 'Resource health could not be refreshed; showing the last loaded results.' : undefined}
          onRetry={() => void healthQuery.refetch()}
          retryLabel="Retry resource health"
          retrying={healthQuery.isFetching}
        >
          <table className="data-table">
            <thead><tr><th>Resource</th><th>Problem</th><th>Cloud</th><th>Checked</th></tr></thead>
            <tbody>
              {items.map((item) => (
                <tr key={`${item.policyId}-${item.artifactId}`}>
                  <td><Link to={pathForInventoryAiAsset(item.artifactId)}>{item.resourceName}</Link><small>{item.nativeKind}</small></td>
                  <td>{item.title}<small>{item.policyId}</small></td>
                  <td>{item.provider}<small>{item.region}</small></td>
                  <td>{timeAgo(item.observedAt) ?? 'Unknown'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </AsyncSection>
      </section>
    </>
  );
}

function PolicyViolationsTab() {
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const policyId = searchParams.get('policyId') ?? undefined;
  const severity = searchParams.get('severity') ?? undefined;
  const nativeKind = searchParams.get('nativeKind') ?? undefined;
  const [status, setStatus] = React.useState('OPEN');
  const [provider, setProvider] = React.useState<'' | AiProvider>('');
  const [subscription, setSubscription] = React.useState('');
  const deferredSubscription = React.useDeferredValue(subscription.trim());
  const findingsQuery = useQuery({
    queryKey: ['ai-security-findings', policyId, status, provider, deferredSubscription, severity, nativeKind],
    queryFn: () => api.listAiSecurityFindings(
      policyId,
      status || undefined,
      0,
      100,
      provider || undefined,
      deferredSubscription || undefined,
      severity,
      nativeKind,
    ),
  });
  const actionQueueQuery = useQuery({
    queryKey: ['ai-action-queue'],
    queryFn: api.listAiActionQueue,
  });

  const items = findingsQuery.data?.items ?? [];
  return (
    <>
      <section className="ai-security-hero findings">
        <div>
          <span className="ai-security-kicker">Configuration evidence, separate from CVEs</span>
          <h2>AI Findings</h2>
          <p>Deterministic policy failures from complete AWS, Azure, and Microsoft Copilot evidence scopes.</p>
          <Link className="btn btn-secondary" to="/findings/ai/exposures">View AI exposure paths</Link>
        </div>
        <select value={provider} onChange={(event) => setProvider(event.target.value as '' | AiProvider)} aria-label="Cloud provider">
          <option value="">All providers</option>
          <option value="AWS">AWS</option>
          <option value="AZURE">Azure</option>
          <option value="MICROSOFT_COPILOT">Microsoft Copilot</option>
        </select>
        <select value={status} onChange={(event) => setStatus(event.target.value)} aria-label="Finding status">
          <option value="OPEN">Open</option>
          <option value="RESOLVED">Resolved</option>
          <option value="SUPPRESSED_BY_POLICY">Suppressed by policy</option>
          <option value="">All states</option>
        </select>
        <label>
          <span className="sr-only">Azure subscription</span>
          <input
            type="search"
            value={subscription}
            placeholder="Filter subscription ID"
            aria-label="Azure subscription"
            onChange={(event) => setSubscription(event.target.value)}
          />
        </label>
      </section>

      {!findingsQuery.data ? (
        <section className="panel">
          <AsyncSection
            state={findingsQuery.isError ? 'error' : 'pending'}
            loadingLabel="Loading AI findings…"
            errorMessage="AI findings could not be loaded."
            onRetry={() => void findingsQuery.refetch()}
            retryLabel="Retry AI findings"
            retrying={findingsQuery.isFetching}
          />
        </section>
      ) : items.length === 0 ? (
        <section className="ai-security-empty">
          <div className="ai-security-empty-mark clean">0</div>
          <h3>No matching AI findings</h3>
          <p>Findings appear only when a policy has complete evidence and returns a deterministic failure.</p>
        </section>
      ) : (
        <>
        <section className="panel ai-security-table-panel">
          <div className="panel-header"><div><h3>Action queue</h3><p className="panel-caption">Open policy findings and validated exposure paths only.</p></div></div>
          <AsyncSection
            state={!actionQueueQuery.data ? (actionQueueQuery.isError ? 'error' : 'pending') : actionQueueQuery.data.length === 0 ? 'empty' : 'ready'}
            loadingLabel="Loading action queue…"
            emptyMessage="No AI actions require review."
            errorMessage="The action queue could not be loaded."
            refreshError={actionQueueQuery.isError && actionQueueQuery.data ? 'The action queue could not be refreshed; showing the last loaded actions.' : undefined}
            onRetry={() => void actionQueueQuery.refetch()}
            retryLabel="Retry action queue"
            retrying={actionQueueQuery.isFetching}
          >
          <table className="data-table"><thead><tr><th>Priority</th><th>Action</th><th>Owner</th><th>Scope</th><th>Recommended breakpoint</th></tr></thead><tbody>
            {actionQueueQuery.data?.slice(0, 10).map((item) => <tr key={`${item.kind}-${item.id}`} onClick={() => navigate(item.kind === 'VALIDATED_EXPOSURE' ? `/findings/ai/exposures/${item.id}` : pathForAiFindingDetail(item.id, `${location.pathname}${location.search}`))}>
              <td><strong>{item.priority}</strong><small>{item.severity}</small></td><td>{item.title}<small>{item.kind.replace(/_/g, ' ')}</small></td><td><AiOwnerTeamCell ownership={item.ownership} /></td><td>{item.provider}<small>{item.accountId}</small></td><td>{item.remediation}</td>
            </tr>)}
          </tbody></table>
          </AsyncSection>
        </section>
        <section className="panel ai-security-table-panel">
          <table className="data-table">
            <thead><tr><th>Finding</th><th>Policy</th><th>Artifact</th><th>State</th><th>Observed</th></tr></thead>
            <tbody>
              {items.map((finding) => (
                <tr
                  key={finding.id}
                  onClick={() => navigate(pathForAiFindingDetail(finding.id, `${location.pathname}${location.search}`))}
                >
                  <td><span className={`severity-badge ${finding.severity.toLowerCase()}`}>{finding.severity}</span><strong>{finding.displayId}</strong></td>
                  <td>{finding.title}<small>v{finding.policyVersion}</small></td>
                  <td>{finding.artifactName}{finding.findingKind === 'AI_EXPOSURE' ? <small>Exposure · {(finding.exposurePaths ?? []).map((path, index) => <React.Fragment key={path.id}>{index > 0 ? ' · ' : ''}<Link to={`/findings/ai/exposures/${path.id}`} onClick={(event) => event.stopPropagation()}>{path.title}</Link></React.Fragment>)}</small> : null}</td>
                  <td><span className="status-pill">{finding.status.replace(/_/g, ' ')}</span></td>
                  <td>{timeAgo(finding.lastObservedAt) ?? 'Unknown'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
        </>
      )}
    </>
  );
}

export function AiFindingsPage() {
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const tab: AiFindingsTab = location.pathname.endsWith('/vulnerabilities') ? 'vulnerabilities'
    : searchParams.get('view') === 'health' ? 'health' : 'violations';

  return (
    <div className="ai-security-page ui2-findings-family">
      <AiFindingsTabBar tab={tab} />
      {tab === 'vulnerabilities' ? <SoftwareVulnerabilitiesTab /> : tab === 'health' ? <ResourceHealthTab /> : <PolicyViolationsTab />}
    </div>
  );
}
