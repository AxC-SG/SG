import React from 'react';
import { api } from '../../api/client';
import { useActor } from '../auth/context';
import { canLaunchCampaigns } from '../auth/roles';
import { LaunchCampaignAction } from '../cve-workbench/components/LaunchCampaignAction';
import { FindingTicketDialog } from './FindingTicketDialog';
import { MaliciousBadge } from './MaliciousBadge';
import { OwnerNotificationStatus } from './OwnerNotificationStatus';
import { canCreateFindingTicket } from './ticketRouting';
import { REMOVED_PENDING_ROTATION, type Finding } from './types';

type Props = {
  finding: Finding;
  canAttest: boolean;
  onClosed: (finding: Finding) => void;
  /** Called after a ticket is raised from the prompt, so the page can reload the finding. */
  onTicketCreated?: () => void;
};

/**
 * A malicious package is fixed by removal and credential rotation, not by upgrading. While the package is present the
 * panel lists the response; once a scan no longer reports it the finding stays open until the owner attests that
 * credentials were rotated and persistence was checked (decision December 12, 2026).
 */
export function MaliciousPackagePanel({ finding, canAttest, onClosed, onTicketCreated }: Props) {
  const actor = useActor();
  const [ticketOpen, setTicketOpen] = React.useState(false);
  const [campaignNotice, setCampaignNotice] = React.useState('');
  const [credentialsRotated, setCredentialsRotated] = React.useState(false);
  const [persistenceChecked, setPersistenceChecked] = React.useState(false);
  const [note, setNote] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const removed = finding.workflowSubstate === REMOVED_PENDING_ROTATION;
  const open = finding.status === 'OPEN';

  async function attest(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const closed = await api.attestMaliciousRemoval(finding.id, {
        credentialsRotated, persistenceChecked, note: note.trim() || undefined,
      });
      onClosed(closed);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'The finding could not be closed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fd3-panel" aria-labelledby="malicious-package-title">
      <div className="fd3-panel-title" id="malicious-package-title">Remove, do not upgrade <MaliciousBadge /></div>
      <div className="fd3-panel-body">
        <p>
          <strong>{finding.packageName} {finding.packageVersion}</strong> is a known malicious package
          ({finding.vulnerabilityId}). Upgrading does not fix it: treat every host and repository where it ran as compromised.
        </p>
        <ol>
          <li>Remove the package and block this version in your package registry or proxy.</li>
          <li>Rotate every credential reachable from the affected host or repository: cloud keys, tokens and AI API keys.</li>
          <li>Check for persistence: start-up hooks, coding-agent configuration and scheduled jobs.</li>
        </ol>
        <OwnerNotificationStatus findingId={finding.id} />
        {open && !finding.incidentId && canCreateFindingTicket(actor, finding.status, finding.incidentId) && (
          <div className="notice warning" role="status">
            <p style={{ margin: '0 0 6px' }}>
              No ticket tracks this yet. Raise one for the owner team so removal and credential rotation are tracked.
            </p>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setTicketOpen(true)}>Create ticket</button>
            <FindingTicketDialog findingId={finding.id} isOpen={ticketOpen} onClose={() => setTicketOpen(false)}
              onCreated={() => onTicketCreated?.()} />
          </div>
        )}
        {open && finding.vulnerabilityId && canLaunchCampaigns(actor) && (
          <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', margin: '8px 0' }}>
            <span className="panel-caption">Other hosts and repositories may have the same package.</span>
            <LaunchCampaignAction cveId={finding.vulnerabilityId} selectedFindingIds={[]}
              label={`Start campaign for ${finding.vulnerabilityId}`} defaultName={`${finding.vulnerabilityId} removal`}
              onLaunched={(name) => setCampaignNotice(`Campaign “${name}” launched for every finding of ${finding.vulnerabilityId}.`)} />
          </div>
        )}
        {campaignNotice && <div className="notice success" role="status">{campaignNotice}</div>}
        {removed && open && (
          <div className="notice" role="status">
            The package is no longer reported. Confirm credential rotation to close this finding.
          </div>
        )}
        {removed && open && canAttest && (
          <form className="ingestion-form" style={{ display: 'grid', gap: 8 }} onSubmit={(event) => void attest(event)}>
            <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <input type="checkbox" checked={credentialsRotated} onChange={(event) => setCredentialsRotated(event.target.checked)} />
              Credentials reachable from the affected hosts were rotated
            </label>
            <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <input type="checkbox" checked={persistenceChecked} onChange={(event) => setPersistenceChecked(event.target.checked)} />
              Persistence (start-up hooks, agent configuration) was checked
            </label>
            <label className="form-field">
              <span>Note (optional)</span>
              <textarea className="form-input" maxLength={2000} value={note} onChange={(event) => setNote(event.target.value)} />
            </label>
            {error && <div className="notice error" role="alert">{error}</div>}
            <div>
              <button type="submit" className="btn btn-primary" disabled={busy || !credentialsRotated || !persistenceChecked}>
                {busy ? 'Closing…' : 'Confirm rotation and close'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
