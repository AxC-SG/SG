import { useMutation, useQueryClient } from '@tanstack/react-query';
import React from 'react';
import { api, type CbomRuleConfiguration } from '../../api/client';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { RuleImpact } from './RuleImpact';

type Rule = CbomRuleConfiguration['rules'][number];
type Target = { rules: Rule[]; enabled: boolean };

const nameOf = (rule: Rule) => rule.title ?? rule.id;

/**
 * The tenant's on/off switch for one or more CBOM rules. The server needs a reason for every change, so both directions are
 * confirmed in a dialog that first shows the impact. Thresholds are sent unchanged.
 */
export function useRuleSwitch(config: CbomRuleConfiguration | undefined, onChanged: () => void) {
  const client = useQueryClient();
  const [target, setTarget] = React.useState<Target | null>(null);
  const [reason, setReason] = React.useState('');

  const requestFor = ({ rules, enabled }: Target, why: string) => {
    const ids = rules.map((rule) => rule.id);
    const others = config!.disabledRuleIds.filter((id) => !ids.includes(id));
    return { parameters: config!.parameters, disabledRuleIds: enabled ? others : [...others, ...ids], reason: why };
  };
  const preview = useMutation({ mutationFn: (next: Target) => api.previewCbomRuleConfiguration(requestFor(next, '')) });
  const change = useMutation({
    mutationFn: ({ why, ...next }: Target & { why: string }) => api.updateCbomRuleConfiguration(requestFor(next, why)),
    onSuccess: (saved) => {
      client.setQueryData(['cbom-rule-configuration'], saved);
      onChanged();
      void client.invalidateQueries({ queryKey: ['cbom-rule-configuration'] });
    },
    onSettled: () => setTarget(null),
  });

  const request = (rules: Rule[], enabled: boolean) => {
    const next = { rules, enabled };
    setReason('');
    setTarget(next);
    preview.mutate(next);
  };

  const last = change.variables;
  const subject = last ? (last.rules.length === 1 ? nameOf(last.rules[0]) : `${last.rules.length} rules`) : '';
  const notice = change.isError ? (
    <div className="notice error" role="alert">
      {subject} could not be turned {last?.enabled ? 'on' : 'off'}: {change.error instanceof Error ? change.error.message : 'the request failed.'}
    </div>
  ) : change.isSuccess ? (
    <div className="notice success" role="status">
      {subject} {last?.rules.length === 1 ? 'is' : 'are'} {last?.enabled ? 'on' : 'off'}. Affected CBOMs are reassessed by the assessment worker.
    </div>
  ) : null;

  const verb = target?.enabled ? 'Turn on' : 'Turn off';
  const count = target?.rules.length ?? 0;
  const dialog = (
    <ConfirmDialog
      isOpen={target != null}
      title={`Turn ${count === 1 ? 'this rule' : `${count} rules`} ${target?.enabled ? 'on' : 'off'}?`}
      message={target ? (
        <>
          {count === 1 ? <p><strong>{nameOf(target.rules[0])}</strong></p> : (
            <ul className="policy-pause-list" aria-label="Selected rules" tabIndex={0}>
              {target.rules.map((rule) => <li key={rule.id}><span>{nameOf(rule)}</span></li>)}
            </ul>
          )}
          {preview.isPending ? <p role="status">Calculating the impact…</p> : null}
          {preview.isError ? (
            <div className="notice error" role="alert">
              The impact could not be calculated, so nothing can be changed yet.{' '}
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => preview.mutate(target)}>Try again</button>
            </div>
          ) : null}
          {preview.data ? <RuleImpact impact={preview.data} /> : null}
          <label>Reason
            <textarea value={reason} rows={2} onChange={(event) => setReason(event.target.value)} />
          </label>
        </>
      ) : null}
      confirmLabel={`${verb}${count > 1 ? ` ${count} rules` : ''}`}
      confirmDisabled={!preview.isSuccess || !reason.trim()}
      busy={change.isPending}
      busyMessage="Saving…"
      onConfirm={() => { if (target) change.mutate({ ...target, why: reason.trim() }); }}
      onCancel={() => setTarget(null)}
    />
  );
  return { request, notice, dialog, isPending: change.isPending };
}
