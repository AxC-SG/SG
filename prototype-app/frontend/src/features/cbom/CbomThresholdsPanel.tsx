import { useQueryClient } from '@tanstack/react-query';
import React from 'react';
import { api, type CbomRuleConfiguration, type CbomRuleImpactPreview } from '../../api/client';
import { titleCase } from './labels';
import { RuleImpact } from './RuleImpact';

const THRESHOLD_LABELS: Record<string, string> = {
  minimumRsaBits: 'Minimum RSA key size (bits)',
  certificateExpiryWarningDays: 'Certificate expiry warning (days)',
  pqcDataLifetimeYears: 'PQC data lifetime (years)',
};

/** The thresholds the rules use: previewed, then activated with a reason. Rule switches are sent unchanged. */
export function CbomThresholdsPanel({ config, isTenantAdmin }: { config: CbomRuleConfiguration; isTenantAdmin: boolean }) {
  const client = useQueryClient();
  // Edits start from the saved thresholds; null means "not edited".
  const [edited, setEdited] = React.useState<Record<string, number> | null>(null);
  const [reason, setReason] = React.useState('');
  const [preview, setPreview] = React.useState<{ key: string; result: CbomRuleImpactPreview } | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [message, setMessage] = React.useState<{ tone: 'success' | 'error'; text: string } | null>(null);

  const parameters = edited ?? config.parameters;
  const request = { parameters, disabledRuleIds: config.disabledRuleIds, reason };
  const key = JSON.stringify([parameters, config.disabledRuleIds]);
  const previewed = preview?.key === key;

  async function run(action: 'preview' | 'activate') {
    setBusy(true);
    setMessage(null);
    try {
      if (action === 'preview') {
        setPreview({ key, result: await api.previewCbomRuleConfiguration(request) });
      } else {
        client.setQueryData(['cbom-rule-configuration'], await api.updateCbomRuleConfiguration(request));
        setMessage({ tone: 'success', text: 'Thresholds activated. Affected CBOMs are reassessed by the assessment worker.' });
        setEdited(null);
        setReason('');
        setPreview(null);
        await client.invalidateQueries({ queryKey: ['cbom-rule-configuration'] });
      }
    } catch (failure) {
      setMessage({ tone: 'error', text: failure instanceof Error ? failure.message : 'The thresholds could not be saved.' });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel" aria-labelledby="cbom-thresholds">
      <div className="panel-header">
        <h3 id="cbom-thresholds">Thresholds</h3>
        <span className="panel-caption">Used by the rules above</span>
      </div>
      <form className="policy-form" onSubmit={(event) => { event.preventDefault(); void run(previewed ? 'activate' : 'preview'); }}>
        <div className="policy-form-grid">
          {Object.entries(parameters).map(([name, value]) => (
            <label key={name}>{THRESHOLD_LABELS[name] ?? titleCase(name.replace(/([A-Z])/g, '_$1'))}
              <input type="number" value={value} disabled={!isTenantAdmin || busy}
                onChange={(event) => setEdited({ ...parameters, [name]: Number(event.target.value) })} />
            </label>
          ))}
        </div>
        {isTenantAdmin && (
          <label>Reason for the change
            <textarea value={reason} onChange={(event) => setReason(event.target.value)} rows={2} disabled={busy} />
          </label>
        )}
        {preview && previewed && <RuleImpact impact={preview.result} />}
        {message && <div className={`notice ${message.tone}`} role={message.tone === 'error' ? 'alert' : 'status'}>{message.text}</div>}
        {isTenantAdmin ? (
          <div className="policy-form-actions">
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => void run('preview')}>Preview impact</button>
            <button type="submit" className="btn btn-primary" disabled={busy || !previewed || !reason.trim()}>Activate thresholds</button>
            {!previewed && <span className="panel-caption">Preview the impact before activating.</span>}
          </div>
        ) : <p className="panel-caption">Only a tenant administrator can change rules and thresholds.</p>}
      </form>
    </section>
  );
}
