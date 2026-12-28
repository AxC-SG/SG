import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import { AsyncSection } from '../components/AsyncSection';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { usePageHeader } from '../app/pageHeaderState';
import { catalogStatus, catalogStatusClass } from '../features/ai-security/catalogStatus';
import type { AiGridCatalogPolicy } from '../features/ai-security/types';
import { formatDate, formatLabel, severityClassName } from '../features/cve-workbench/formatting';

function labels(value: unknown): string {
  return Array.isArray(value) && value.length ? value.map(String).map(formatLabel).join(', ') : '—';
}

function frameworkMappings(value: unknown): Array<{ name: string; control: string; type: string }> {
  return Array.isArray(value) ? value.map((item) => ({
    name: `${formatLabel(item.framework ?? 'Framework')}${item.frameworkVersion ? ` ${item.frameworkVersion}` : ''}`,
    control: item.controlId ?? '—',
    type: item.mappingType === 'INFORMATIVE' ? 'SUPPORTING (legacy)' : (item.mappingType ?? '—'),
  })) : [];
}

function Attribute({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="cvd-tech-attr"><span className="cvd-tech-attr-label">{label}</span><span className="cvd-tech-attr-value">{children}</span></div>
  );
}

const STATUS_EXPLANATION = {
  LIVE: 'Checked in every tenant, except where a tenant admin has turned it off.',
  PAUSED: 'Not checked in any tenant. Its findings are deferred until it is resumed.',
  DRAFT: 'Not live in this environment.',
  RETIRED: 'Withdrawn from the catalog. Its version history is kept.',
};

export function PlatformAiPolicyDetailPage({ policyId }: { policyId: string }) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const [selectedVersion, setSelectedVersion] = React.useState<string | null>(null);
  const [confirming, setConfirming] = React.useState(false);
  const catalog = useQuery({ queryKey: ['platform-ai-grid-policies'], queryFn: api.listPlatformAiGridPolicies });
  const policy: AiGridCatalogPolicy | undefined = catalog.data?.find((item) => item.policyId === policyId);
  usePageHeader(policy ? { title: policy.name } : null);
  const version = selectedVersion ?? policy?.version;
  const detail = useQuery({
    queryKey: ['platform-ai-grid-policy-detail', policyId, version],
    queryFn: () => api.getPlatformAiGridPolicyDetail(policyId, version!),
    enabled: Boolean(version),
  });
  const versions = useQuery({
    queryKey: ['platform-ai-grid-policy-versions', policyId],
    queryFn: () => api.listPlatformAiGridPolicyVersions(policyId),
    enabled: Boolean(policy),
  });
  const pause = useMutation({
    mutationFn: (paused: boolean) => api.setPlatformAiGridPolicyPaused(policyId, paused),
    onSettled: () => setConfirming(false),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['platform-ai-grid-policies'] }),
  });

  if (!policy) {
    return (
      <section className="cvd2-page ai-policy-detail-page ui2-governance-family">
        {catalog.isPending || catalog.isError ? (
          <AsyncSection state={catalog.isPending ? 'pending' : 'error'} loadingLabel="Loading policy…" errorMessage="The policy catalog could not be loaded." onRetry={() => void catalog.refetch()} retrying={catalog.isFetching} />
        ) : (
          <div className="empty-state">
            <p>Policy <strong>{policyId}</strong> was not found.</p>
            <button type="button" className="btn btn-secondary" onClick={() => navigate('/platform/ai-policies')}>← Back</button>
          </div>
        )}
      </section>
    );
  }

  const status = catalogStatus(policy);
  const definition = detail.data;
  const mappings = frameworkMappings(definition?.frameworkMappings);
  return (
    <section className="cvd2-page ai-policy-detail-page platform-policy-detail-page ui2-governance-family">
      <div className="ai-policy-detail-topbar">
        <button type="button" className="cvd-ov-link" onClick={() => navigate('/platform/ai-policies')}>← Back to Policy distribution</button>
        {policy.paused ? (
          <button type="button" className="btn btn-primary" disabled={pause.isPending} onClick={() => pause.mutate(false)}>{pause.isPending ? 'Resuming…' : 'Resume policy'}</button>
        ) : status === 'RETIRED' ? null : (
          <button type="button" className="btn btn-secondary" disabled={pause.isPending} onClick={() => setConfirming(true)}>Pause policy</button>
        )}
      </div>
      {pause.isError ? <p className="notice error" role="alert">The policy could not be {pause.variables ? 'paused' : 'resumed'}. Its previous state is unchanged.</p> : null}
      {pause.isSuccess ? <p className="notice success" role="status">Policy {pause.data.paused ? 'paused. Its findings are being deferred in each tenant.' : 'resumed. Its findings are being restored in each tenant.'}</p> : null}
      <div className="cvd2-tab-content"><div className="cvd2-overview-body">
        <div className="cvd2-overview-main">
          <div className="cvd2-panel">
            <div className="cvd-ov-left">
              <div className="cvd-ov-meta"><span className={catalogStatusClass(status)}>{formatLabel(status)}</span><span className="cvd-ov-meta-eval">· {STATUS_EXPLANATION[status]}</span></div>
              <div className="cvd-ov-first-seen">{policy.policyId}</div>
              <h2 className="cvd-ov-cve-id">{policy.name}</h2>
              <div className="cvd-ov-badges">
                <span className={severityClassName(policy.severity)}>{policy.severity}</span>
                <span className="cvd-signal-pill">{formatLabel(policy.provider)}</span>
                <span className="cvd-signal-pill">Version {policy.version}</span>
              </div>
            </div>
            <p className="cvd-ov-description">{policy.description}</p>
          </div>
          <div className="cvd2-panel">
            <div className="cvd2-panel-hdr">Version history</div>
            {versions.data ? (
              <div className="table-scroll" role="region" aria-label="Version history" tabIndex={0}>
                <table className="data-table">
                  <thead><tr><th>Version</th><th>State</th><th>Went live</th><th>Release notes</th><th><span className="ui2-sr-only">Actions</span></th></tr></thead>
                  <tbody>{versions.data.map((item) => (
                    <tr key={item.version}>
                      <td><strong>{item.version}</strong></td>
                      <td>{formatLabel(item.lifecycle)}</td>
                      <td>{item.publishedAt ? formatDate(item.publishedAt) : '—'}</td>
                      <td>{item.releaseNotes || '—'}</td>
                      <td><button type="button" className="btn btn-secondary btn-sm" aria-label={item.version === version ? `Shown below: version ${item.version}` : `View version ${item.version}`} aria-pressed={item.version === version} onClick={() => setSelectedVersion(item.version)}>{item.version === version ? 'Shown below' : 'View'}</button></td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            ) : (
              <AsyncSection state={versions.isError ? 'error' : 'pending'} loadingLabel="Loading versions…" errorMessage="The version history could not be loaded." onRetry={() => void versions.refetch()} retrying={versions.isFetching} />
            )}
          </div>
          <div className="cvd2-panel">
            <div className="cvd2-panel-hdr">Definition · version {version}</div>
            {definition ? (
              <>
                <div className="platform-policy-copy">
                  <p>{definition.securityIntent ?? definition.description}</p>
                  {definition.applicabilityNotes ? <p>{definition.applicabilityNotes}</p> : null}
                </div>
                <div className="cvd-tech-attrs">
                  <Attribute label="Severity">{formatLabel(definition.severity)}</Attribute>
                  <Attribute label="Control objective">{definition.controlObjectiveName ?? definition.controlObjectiveId}</Attribute>
                  <Attribute label="Native types">{labels(definition.nativeKinds)}</Attribute>
                  <Attribute label="Evaluation">{formatLabel(definition.evaluationMode)}</Attribute>
                  <Attribute label="Required facts">{labels(definition.requiredFacts)}</Attribute>
                  <Attribute label="Required capabilities">{labels(definition.requiredCapabilities)}</Attribute>
                  <Attribute label="Source"><span className="mono">{definition.packageSourceRef}</span></Attribute>
                </div>
                <details className="policy-technical-details platform-policy-copy">
                  <summary>Rule logic</summary>
                  <pre>{JSON.stringify(definition.evaluationDefinition, null, 2)}</pre>
                </details>
              </>
            ) : (
              <AsyncSection state={detail.isError ? 'error' : 'pending'} loadingLabel="Loading definition…" errorMessage="This version's definition could not be loaded." onRetry={() => void detail.refetch()} retrying={detail.isFetching} />
            )}
          </div>
        </div>
        <aside className="cvd2-overview-sidebar">
          <div className="cvd2-panel">
            <div className="cvd2-panel-hdr">Framework mappings{definition ? ` · ${mappings.length}` : ''}</div>
            <div className="cvd-refs-list">
              {mappings.map((mapping) => (
                <div key={`${mapping.name}-${mapping.control}`} className="cvd-ref-row"><span>{mapping.name}</span><span className="cvd-src-tag">{mapping.control} · {formatLabel(mapping.type)}</span></div>
              ))}
              {definition && mappings.length === 0 ? <p className="cvd-ov-description">No structured framework mappings.</p> : null}
            </div>
          </div>
          <div className="cvd2-panel">
            <div className="cvd2-panel-hdr">Remediation</div>
            <p className="cvd-ov-description platform-policy-copy">{definition?.remediation ?? definition?.remediationIntent ?? '—'}</p>
          </div>
        </aside>
      </div></div>
      <ConfirmDialog
        isOpen={confirming}
        title="Pause this policy for every tenant?"
        message={<p><strong>{policy.name}</strong> will stop being checked in every tenant and its open findings will be deferred until you resume it.</p>}
        confirmLabel="Pause policy"
        busy={pause.isPending}
        busyMessage="Pausing the policy…"
        onConfirm={() => pause.mutate(true)}
        onCancel={() => setConfirming(false)}
      />
    </section>
  );
}
