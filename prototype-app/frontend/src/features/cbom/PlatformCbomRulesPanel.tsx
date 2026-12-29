import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type PlatformCbomRule } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { formatDate, severityBadgeClass, titleCase } from './labels';

/** Platform owners pause a crypto rule for every tenant, for example when it raises wrong findings, and resume it later. */
export function PlatformCbomRulesPanel() {
  const client = useQueryClient();
  const query = useQuery({ queryKey: ['platform-cbom-rules'], queryFn: api.listPlatformCbomRules });
  const [target, setTarget] = React.useState<PlatformCbomRule | null>(null);
  const [reason, setReason] = React.useState('');
  const change = useMutation({
    mutationFn: ({ rule, paused, why }: { rule: PlatformCbomRule; paused: boolean; why: string }) =>
      api.setPlatformCbomRulePaused(rule.id, paused, why),
    onSettled: () => setTarget(null),
    onSuccess: () => client.invalidateQueries({ queryKey: ['platform-cbom-rules'] }),
  });
  const last = change.variables;
  const rules = query.data ?? [];

  return (
    <section className="panel policy-catalog-panel" aria-labelledby="platform-cbom-rules">
      <div className="panel-header policy-catalog-header">
        <div>
          <h3 id="platform-cbom-rules">Crypto rules</h3>
          <p className="panel-caption">
            The rules that check CBOMs. Pausing one stops it for every tenant and defers its open findings. Resuming it checks active
            CBOMs again and restores the findings that still apply, except where a tenant switched the rule off.
          </p>
        </div>
        {query.data && <span className="policy-results-count">{rules.filter((rule) => rule.paused).length} of {rules.length} paused</span>}
      </div>
      {change.isError && (
        <div className="notice error" role="alert">
          {last?.rule.title} could not be {last?.paused ? 'paused' : 'resumed'}. Its previous state is unchanged.
        </div>
      )}
      {change.isSuccess && (
        <div className="notice success" role="status">
          {last?.rule.title} is {last?.paused ? 'paused' : 'running again'}. Tenants pick this up within a few minutes.
        </div>
      )}
      <AsyncSection
        state={query.isPending ? 'pending' : query.isError ? 'error' : 'ready'}
        loadingLabel="Loading crypto rules…"
        errorMessage="The crypto rules could not be loaded."
        onRetry={() => void query.refetch()}
        retryLabel="Retry crypto rules"
        retrying={query.isFetching}
      >
        <div className="table-scroll" role="region" aria-label="Crypto rules table" tabIndex={0}>
          <table className="data-table">
            <thead><tr><th>Rule</th><th>Severity</th><th>Category</th><th>Status</th><th>Last change</th><th><span className="ui2-sr-only">Actions</span></th></tr></thead>
            <tbody>
              {rules.map((rule) => (
                <tr key={rule.id}>
                  <td><strong>{rule.title}</strong><br /><small>{rule.id}</small></td>
                  <td><span className={`status-badge ${severityBadgeClass(rule.severity)}`}>{titleCase(rule.severity)}</span></td>
                  <td>{titleCase(rule.category)}</td>
                  <td><span className={`status-badge ${rule.paused ? 'warning' : 'success'}`}>{rule.paused ? 'Paused' : 'Running'}</span></td>
                  <td>
                    {rule.lastChange
                      ? <>{rule.lastChange.paused ? 'Paused' : 'Resumed'} by {rule.lastChange.changedBy}, {formatDate(rule.lastChange.changedAt)}<br /><small>{rule.lastChange.reason}</small></>
                      : '—'}
                  </td>
                  <td>
                    <button type="button" className="btn btn-secondary btn-sm" disabled={change.isPending}
                      aria-label={`${rule.paused ? 'Resume' : 'Pause'} ${rule.title}`}
                      onClick={() => { setReason(''); setTarget(rule); }}>
                      {rule.paused ? 'Resume' : 'Pause'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </AsyncSection>
      <ConfirmDialog
        isOpen={target != null}
        title={target?.paused ? 'Resume this rule for every tenant?' : 'Pause this rule for every tenant?'}
        message={target ? (
          <>
            <p><strong>{target.title}</strong> {target.paused
              ? 'will check CBOMs again, except where a tenant switched it off.'
              : 'will not check CBOMs in any tenant. Its open findings are deferred, not marked as fixed.'}</p>
            <label>Reason
              <textarea value={reason} maxLength={500} rows={2} onChange={(event) => setReason(event.target.value)} />
            </label>
          </>
        ) : null}
        confirmLabel={target?.paused ? 'Resume rule' : 'Pause rule'}
        confirmDisabled={!reason.trim()}
        busy={change.isPending}
        busyMessage="Saving…"
        onConfirm={() => { if (target) change.mutate({ rule: target, paused: !target.paused, why: reason.trim() }); }}
        onCancel={() => setTarget(null)}
      />
    </section>
  );
}
