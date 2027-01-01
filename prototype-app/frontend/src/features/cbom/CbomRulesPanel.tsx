import { useQuery, useQueryClient } from '@tanstack/react-query';
import React from 'react';
import { api, type CbomRuleConfigurationRequest, type CbomRuleImpactPreview, type FrameworkRuleResult } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { formatDate, severityBadgeClass, titleCase } from './labels';

const FRAMEWORK_RESULTS: Record<FrameworkRuleResult, string> = {
  ACCEPTED: 'Accepted', NOT_ACCEPTED: 'Not accepted', CONDITIONAL: 'Depends on use', UNKNOWN: 'Unknown', NOT_COVERED: 'Not covered',
};

/** Tenant CBOM rules: which ones run, their parameters, impact preview and audited activation. */
export function CbomRulesPanel() {
  const actor = useActor();
  const isTenantAdmin = hasRole(actor, 'TENANT_ADMIN');
  const client = useQueryClient();
  const query = useQuery({ queryKey: ['cbom-rule-configuration'], queryFn: () => api.getCbomRuleConfiguration() });
  const requiresBackendUpgrade = query.isSuccess && !Array.isArray(query.data?.disabledRuleIds);
  const config = requiresBackendUpgrade ? undefined : query.data;
  const [draft, setDraft] = React.useState<CbomRuleConfigurationRequest | null>(null);
  const [preview, setPreview] = React.useState<{ key: string; result: CbomRuleImpactPreview } | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [message, setMessage] = React.useState<{ tone: 'success' | 'error'; text: string } | null>(null);

  React.useEffect(() => {
    if (config && !draft) {
      setDraft({ parameters: { ...config.parameters }, disabledRuleIds: [...config.disabledRuleIds], reason: '' });
    }
  }, [config, draft]);

  const draftKey = draft ? JSON.stringify({ ...draft, reason: undefined }) : '';
  const previewed = preview?.key === draftKey;

  async function run(action: 'preview' | 'activate') {
    if (!draft) return;
    setBusy(true);
    setMessage(null);
    try {
      if (action === 'preview') {
        setPreview({ key: draftKey, result: await api.previewCbomRuleConfiguration(draft) });
      } else {
        client.setQueryData(['cbom-rule-configuration'], await api.updateCbomRuleConfiguration(draft));
        setMessage({ tone: 'success', text: 'Rule configuration activated. Affected CBOMs are reassessed by the assessment worker.' });
        setDraft(null);
        setPreview(null);
        await client.invalidateQueries({ queryKey: ['cbom-rule-configuration'] });
      }
    } catch (failure) {
      setMessage({ tone: 'error', text: failure instanceof Error ? failure.message : 'The rule configuration could not be saved.' });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel cbom-rules-panel">
      <div className="panel-header">
        <h3>CBOM rule package</h3>
        {config && <span className="panel-caption">{config.packageId} · version {config.effectiveVersion}</span>}
      </div>
      <AsyncSection state={query.isPending ? 'pending' : query.isError || requiresBackendUpgrade ? 'error' : 'ready'} loadingLabel="Loading rule configuration…"
        errorMessage={requiresBackendUpgrade
          ? 'The running backend needs an upgrade before CBOM policy settings can be viewed or changed. Your saved settings have not been changed.'
          : 'The CBOM rule configuration could not be loaded.'} onRetry={() => void query.refetch()} retryLabel="Retry rule configuration">
        {config && draft && (
          <>
            <form className="crypto-campaign-form" onSubmit={(event) => { event.preventDefault(); void run(previewed ? 'activate' : 'preview'); }}>
              <fieldset disabled={!isTenantAdmin || busy}>
                <legend>Parameters</legend>
                {Object.entries(draft.parameters).map(([name, value]) => (
                  <label key={name}>{titleCase(name.replace(/([A-Z])/g, '_$1'))}
                    <input type="number" value={value} onChange={(event) => setDraft({ ...draft, parameters: { ...draft.parameters, [name]: Number(event.target.value) } })} />
                  </label>
                ))}
              </fieldset>
              {isTenantAdmin && (
                <label>Reason for the change
                  <textarea value={draft.reason} onChange={(event) => setDraft({ ...draft, reason: event.target.value })} rows={2} disabled={busy} />
                </label>
              )}
              {preview && previewed && (
                <div className="notice" role="status">
                  <div>
                    Impact over {preview.result.activeComponents} active components: weak-key findings {preview.result.currentWeakKeyFindings}
                    {' → '}{preview.result.projectedWeakKeyFindings}; expiring-certificate findings {preview.result.currentExpiringCertificateFindings}
                    {' → '}{preview.result.projectedExpiringCertificateFindings}.
                  </div>
                  {Object.keys(preview.result.changedParameters).length > 0 && (
                    <div>Parameters: {Object.entries(preview.result.changedParameters).map(([name, [before, after]]) => `${name} ${before ?? '—'} → ${after}`).join('; ')}.</div>
                  )}
                  {preview.result.rulesTurnedOff.length > 0 && (
                    <div>
                      <strong>Switches off {preview.result.rulesTurnedOff.join(', ')}.</strong> {preview.result.findingsToDefer} open
                      {' '}{preview.result.findingsToDefer === 1 ? 'finding is' : 'findings are'} deferred, not marked as fixed. Builds that these
                      findings would block can now pass.
                    </div>
                  )}
                  {preview.result.rulesTurnedOn.length > 0 && (
                    <div>Switches on {preview.result.rulesTurnedOn.join(', ')}. Active CBOMs are checked again and findings that still apply reopen.</div>
                  )}
                  <div className="panel-caption">Bounds: {preview.result.safetyBounds.join(', ')}.</div>
                </div>
              )}
              {message && <div className={`notice ${message.tone}`} role={message.tone === 'error' ? 'alert' : 'status'}>{message.text}</div>}
              {isTenantAdmin ? (
                <div className="cbom-report-actions">
                  <button type="button" className="btn btn-secondary btn-sm" disabled={busy} onClick={() => void run('preview')}>Preview impact</button>
                  <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !previewed || !draft.reason.trim()}>Activate configuration</button>
                  {!previewed && <span className="panel-caption">Preview the impact of these settings before activating them.</span>}
                </div>
              ) : <p className="panel-caption">Only a tenant administrator can change the rule configuration.</p>}
            </form>
            <section aria-labelledby="cbom-package-rules">
              <h4 id="cbom-package-rules">Rules in this package ({config.rules.length})</h4>
              <p className="panel-caption">
                A tenant administrator can switch any rule off for this workspace; the change is previewed and activated with the
                rest of the configuration. Open findings of a rule that is off are deferred and return when it is switched on, if
                they still apply. Thresholds shown are this workspace&apos;s current values. Frameworks shows whether each framework
                accepts what the rule finds.
              </p>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr><th>Rule</th><th>Severity</th><th>Runs</th><th>Category</th><th>Frameworks</th><th>When it fires</th><th>Recommended fix</th><th>Open findings</th></tr>
                  </thead>
                  <tbody>
                    {config.rules.map((rule) => (
                      <tr key={rule.id}>
                        <td><strong>{rule.title ?? rule.id}</strong><div className="panel-caption mono">{rule.id} v{rule.version}</div></td>
                        <td>{rule.severity ? <span className={`status-badge ${severityBadgeClass(rule.severity)}`}>{rule.severity}</span> : '—'}</td>
                        <td>
                          <label>
                            <input type="checkbox" disabled={!isTenantAdmin || busy}
                              checked={!draft.disabledRuleIds.includes(rule.id)}
                              aria-label={`Run ${rule.title ?? rule.id}`}
                              onChange={(event) => setDraft({ ...draft, disabledRuleIds: event.target.checked
                                ? draft.disabledRuleIds.filter((id) => id !== rule.id)
                                : [...draft.disabledRuleIds, rule.id] })} />
                            {' '}{draft.disabledRuleIds.includes(rule.id) ? 'Off' : 'On'}
                          </label>
                          {rule.paused && <div className="panel-caption">Paused by the platform</div>}
                        </td>
                        <td>{titleCase(rule.category)}</td>
                        <td>
                          {rule.frameworks?.length ? rule.frameworks.map((framework) => (
                            <div key={framework.frameworkId} title={framework.reason ?? framework.title}>
                              <strong>{framework.name}</strong>: {FRAMEWORK_RESULTS[framework.result]}
                            </div>
                          )) : '—'}
                        </td>
                        <td>{rule.condition ?? '—'}</td>
                        <td>{rule.recommendation ?? '—'}</td>
                        <td>{rule.openFindings}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
            <section aria-labelledby="cbom-rule-releases">
              <h4 id="cbom-rule-releases">Release notes</h4>
              <p className="panel-caption">The newest version runs for every workspace. CBOMs are checked again when a new version is released.</p>
              <ul className="cbom-claim-list">
                {config.versions.map((version) => (
                  <li key={version.version}>
                    <strong>{version.version}</strong>{version.version === config.effectiveVersion ? ' (in use)' : ''}, {formatDate(version.releasedAt)}
                    <div className="panel-caption">{version.releaseNotes}</div>
                  </li>
                ))}
              </ul>
            </section>
            {config.history.length > 0 && (
              <section aria-labelledby="cbom-rule-history">
                <h4 id="cbom-rule-history">Change history</h4>
                <ul className="cbom-claim-list">
                  {config.history.map((entry) => (
                    <li key={entry.id}>
                      <strong>{entry.action === 'ROLLOUT_UPGRADE' ? `Updated to ${entry.toVersion ?? 'a new version'}` : 'Configuration changed'}</strong>
                      {' '}by {entry.actor}, {formatDate(entry.createdAt)}
                      <div className="panel-caption">{entry.reason}</div>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </>
        )}
      </AsyncSection>
    </div>
  );
}
