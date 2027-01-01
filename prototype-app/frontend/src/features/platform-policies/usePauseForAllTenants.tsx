import React from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { severityClassName } from '../cve-workbench/formatting';

/** Something the platform can pause for every tenant: an AI policy or a crypto rule. */
export type Pausable<T> = {
  /** Singular and plural, as the page names them. */
  noun: [string, string];
  queryKey: string;
  describe: (item: T) => { id: string; name: string; severity: string };
  save: (ids: string[], paused: boolean, reason: string) => Promise<unknown>;
  /** What the change does, in full sentences. */
  effect: (items: T[], paused: boolean) => string;
};

type Target<T> = { items: T[]; paused: boolean };

/** The platform's pause and resume, for one item or several at once. Both are confirmed and need a reason. */
export function usePauseForAllTenants<T>({ noun: [one, many], queryKey, describe, save, effect }: Pausable<T>, onChanged?: () => void) {
  const client = useQueryClient();
  const [target, setTarget] = React.useState<Target<T> | null>(null);
  const [reason, setReason] = React.useState('');
  const change = useMutation({
    mutationFn: ({ items, paused, why }: Target<T> & { why: string }) => save(items.map((item) => describe(item).id), paused, why),
    onSettled: () => setTarget(null),
    onSuccess: () => {
      onChanged?.();
      return client.invalidateQueries({ queryKey: [queryKey] });
    },
  });
  const request = (items: T[], paused: boolean) => { setReason(''); setTarget({ items, paused }); };
  const last = change.variables;
  const lastSubject = last ? (last.items.length === 1 ? describe(last.items[0]).name : `${last.items.length} ${many}`) : '';
  const notice = change.isError ? (
    <div className="notice error" role="alert">
      {lastSubject} could not be {last?.paused ? 'paused' : 'resumed'}. Nothing was changed.
    </div>
  ) : change.isSuccess ? (
    <div className="notice success" role="status">
      {lastSubject} {last?.items.length === 1 ? 'is' : 'are'} {last?.paused ? 'paused' : 'resumed'}. Tenants pick this up within a few minutes.
    </div>
  ) : null;
  const verb = target?.paused ? 'Pause' : 'Resume';
  const count = target?.items.length ?? 0;
  const dialog = (
    <ConfirmDialog
      isOpen={target != null}
      title={`${verb} ${count === 1 ? `this ${one}` : `${count} ${many}`} for every tenant?`}
      message={target ? (
        <>
          {count === 1 ? <p><strong>{describe(target.items[0]).name}</strong></p> : (
            <ul className="policy-pause-list" aria-label={`Selected ${many}`} tabIndex={0}>
              {target.items.map(describe).map((item) => (
                <li key={item.id}><span>{item.name}</span><span className={severityClassName(item.severity)}>{item.severity}</span></li>
              ))}
            </ul>
          )}
          <p>{effect(target.items, target.paused)}</p>
          <label>Reason
            <textarea value={reason} maxLength={500} rows={2} onChange={(event) => setReason(event.target.value)} />
          </label>
        </>
      ) : null}
      confirmLabel={`${verb} ${count > 1 ? `${count} ${many}` : one}`}
      confirmDisabled={!reason.trim()}
      busy={change.isPending}
      busyMessage="Saving…"
      onConfirm={() => { if (target) change.mutate({ ...target, why: reason.trim() }); }}
      onCancel={() => setTarget(null)}
    />
  );
  return { request, notice, dialog, isPending: change.isPending };
}
