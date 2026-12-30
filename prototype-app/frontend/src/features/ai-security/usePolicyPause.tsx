import React from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { severityClassName } from '../cve-workbench/formatting';
import { catalogStatus } from './catalogStatus';
import type { AiGridCatalogPolicy } from './types';

type PauseTarget = { policies: AiGridCatalogPolicy[]; paused: boolean };

const subject = ({ policies }: PauseTarget) => (policies.length === 1 ? 'this policy' : `${policies.length} policies`);

/** What a pause or resume does. A draft is not running, so resuming one does not start it. */
function effect({ policies, paused }: PauseTarget): string {
  const many = policies.length > 1;
  const drafts = policies.filter((policy) => catalogStatus(policy) === 'DRAFT').length;
  const main = paused
    ? `${many ? 'They' : 'It'} will stop being checked in every tenant. Open findings are deferred, not marked as fixed.`
    : `${many ? 'They' : 'It'} will be checked again and the findings that still apply are restored, except where a tenant turned the policy off.`;
  if (drafts === 0) return main;
  const draftNote = paused ? 'stay off when a release makes them live' : 'stay off until a release makes them live';
  if (drafts < policies.length) return `${main} ${drafts} of them ${drafts === 1 ? 'is a draft' : 'are drafts'}: drafts ${draftNote}.`;
  return many ? `They are drafts, so they are not running now. They ${draftNote}.`
    : `It is a draft, so it is not running now. It ${draftNote.replace('stay', 'stays').replace('them', 'it')}.`;
}

/** The platform's pause and resume, for one policy or several at once. Both are confirmed and need a reason. */
export function usePolicyPause(onChanged?: () => void) {
  const client = useQueryClient();
  const [target, setTarget] = React.useState<PauseTarget | null>(null);
  const [reason, setReason] = React.useState('');
  const change = useMutation({
    mutationFn: ({ policies, paused, why }: PauseTarget & { why: string }) =>
      api.setPlatformAiGridPoliciesPaused(policies.map((policy) => policy.policyId), paused, why),
    onSettled: () => setTarget(null),
    onSuccess: () => {
      onChanged?.();
      return client.invalidateQueries({ queryKey: ['platform-ai-grid-policies'] });
    },
  });
  const request = (policies: AiGridCatalogPolicy[], paused: boolean) => { setReason(''); setTarget({ policies, paused }); };
  const last = change.variables;
  const lastSubject = last ? (last.policies.length === 1 ? last.policies[0].name : `${last.policies.length} policies`) : '';
  const notice = change.isError ? (
    <div className="notice error" role="alert">
      {lastSubject} could not be {last?.paused ? 'paused' : 'resumed'}. Nothing was changed.
    </div>
  ) : change.isSuccess ? (
    <div className="notice success" role="status">
      {lastSubject} {last?.policies.length === 1 ? 'is' : 'are'} {last?.paused ? 'paused' : 'resumed'}. Tenants pick this up within a few minutes.
    </div>
  ) : null;
  const verb = target?.paused ? 'Pause' : 'Resume';
  const dialog = (
    <ConfirmDialog
      isOpen={target != null}
      title={target ? `${verb} ${subject(target)} for every tenant?` : ''}
      message={target ? (
        <>
          {target.policies.length === 1 ? <p><strong>{target.policies[0].name}</strong></p> : (
            <ul className="policy-pause-list" aria-label="Selected policies" tabIndex={0}>
              {target.policies.map((policy) => (
                <li key={policy.policyId}><span>{policy.name}</span><span className={severityClassName(policy.severity)}>{policy.severity}</span></li>
              ))}
            </ul>
          )}
          <p>{effect(target)}</p>
          <label>Reason
            <textarea value={reason} maxLength={500} rows={2} onChange={(event) => setReason(event.target.value)} />
          </label>
        </>
      ) : null}
      confirmLabel={`${verb} ${target && target.policies.length > 1 ? `${target.policies.length} policies` : 'policy'}`}
      confirmDisabled={!reason.trim()}
      busy={change.isPending}
      busyMessage="Saving…"
      onConfirm={() => { if (target) change.mutate({ ...target, why: reason.trim() }); }}
      onCancel={() => setTarget(null)}
    />
  );
  return { request, notice, dialog, isPending: change.isPending };
}
