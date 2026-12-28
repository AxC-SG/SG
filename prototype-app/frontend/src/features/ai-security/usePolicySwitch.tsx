import React from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { invalidateAiAssessmentQueries } from './assessment';

type SwitchTarget = { id: string; name: string; openFindings: number };

const findings = (count: number) => `${count.toLocaleString()} open finding${count === 1 ? '' : 's'}`;

/**
 * The tenant's on/off switch for a policy. Turning one off defers its open findings, so it is confirmed first with the
 * number of findings affected; turning it on needs no confirmation.
 */
export function usePolicySwitch() {
  const queryClient = useQueryClient();
  const [confirming, setConfirming] = React.useState<SwitchTarget | null>(null);
  const mutation = useMutation({
    mutationFn: ({ target, enabled }: { target: SwitchTarget; enabled: boolean }) => api.setAiGridPolicyEnabled(target.id, enabled),
    onSettled: () => setConfirming(null),
    onSuccess: () => {
      void invalidateAiAssessmentQueries(queryClient);
      for (const key of ['ai-security-policies', 'ai-security-policy', 'ai-grid-policies', 'ai-security-findings-for-policy', 'ai-security-findings-all']) {
        void queryClient.invalidateQueries({ queryKey: [key] });
      }
    },
  });
  const request = (target: SwitchTarget, enabled: boolean) => {
    if (enabled) mutation.mutate({ target, enabled }); else setConfirming(target);
  };
  const last = mutation.variables;
  const notice = mutation.isError ? (
    <div className="notice error" role="alert">
      The policy could not be turned {last?.enabled ? 'on' : 'off'}. Its previous state is unchanged.
    </div>
  ) : mutation.isSuccess ? (
    <div className="notice success" role="status">
      {last?.target.name} is {mutation.data.enabled ? 'on' : 'off'}.
      {mutation.data.affectedFindings > 0
        ? ` ${mutation.data.affectedFindings.toLocaleString()} finding${mutation.data.affectedFindings === 1 ? ' was' : 's were'} ${mutation.data.enabled ? 'restored' : 'deferred'}.`
        : ''}
    </div>
  ) : null;
  const dialog = (
    <ConfirmDialog
      isOpen={confirming != null}
      title="Turn this policy off?"
      message={confirming ? (
        <>
          <p><strong>{confirming.name}</strong> will no longer be checked in this workspace.</p>
          <p>{confirming.openFindings > 0
            ? `Its ${findings(confirming.openFindings)} will be deferred. Turning the policy on again restores the ones that still apply.`
            : 'It has no open findings.'}</p>
        </>
      ) : null}
      confirmLabel="Turn off"
      busy={mutation.isPending}
      busyMessage="Turning the policy off…"
      onConfirm={() => { if (confirming) mutation.mutate({ target: confirming, enabled: false }); }}
      onCancel={() => setConfirming(null)}
    />
  );
  return { request, notice, dialog, pendingId: mutation.isPending ? last?.target.id : undefined };
}
