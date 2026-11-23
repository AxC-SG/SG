import React from 'react';
import { ticketRoutingChangedPreview } from '../../api/client';
import { Dialog } from '../../components/Dialog';
import type { BatchOverride, FindingTicketResponse, TicketPreview } from '../connect/types';
import { MAX_OVERRIDE_REASON, routingSourceLabel } from './ticketRouting';
import { batchOverrideKey, useCveTicketRouting } from './useCveTicketRouting';
import type { CveTicketTarget, TicketChoice } from './useCveTicketRouting';

type Draft = { group: string; reason: string };

/**
 * Shared ticket confirmation for a CVE and its components. With canonical routing it shows one row per routing batch,
 * the findings that cannot be routed and the excluded ones, lets the user override a batch's group with a reason, and
 * creates with the preview's hash. A 409 TICKET_ROUTING_CHANGED replaces the preview and needs a new confirmation.
 * Without canonical routing it creates exactly as before, without a hash.
 */
export function CveTicketRoutingDialog({ target, open, onClose, onCreated }: {
  target: CveTicketTarget; open: boolean; onClose: () => void; onCreated: (tickets: FindingTicketResponse[]) => void;
}) {
  const [choice, setChoice] = React.useState<TicketChoice>({});
  const [editing, setEditing] = React.useState<string | null>(null);
  const [draft, setDraft] = React.useState<Draft>({ group: '', reason: '' });
  const [fresh, setFresh] = React.useState<TicketPreview | null>(null);
  const [acknowledged, setAcknowledged] = React.useState(false);
  const [pending, setPending] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const { preview: query, create } = useCveTicketRouting(target, choice, open);
  const preview = fresh ?? query.data ?? null;
  const routingChanged = fresh !== null;

  const applyChoice = (next: TicketChoice) => { setFresh(null); setAcknowledged(false); setError(null); setChoice(next); };
  const startEdit = (key: string) => {
    const existing = choice.batchOverrides?.[key];
    setEditing(key);
    setDraft({ group: existing?.assignmentGroup ?? '', reason: existing?.reason ?? '' });
  };
  const reasonTrimmed = draft.reason.trim();
  const draftInvalid = draft.group.trim() === '' || reasonTrimmed === '' || reasonTrimmed.length > MAX_OVERRIDE_REASON;
  const setOverride = (key: string, value: BatchOverride | null) => {
    const next = { ...(choice.batchOverrides ?? {}) };
    if (value) next[key] = value; else delete next[key];
    applyChoice({ ...choice, batchOverrides: Object.keys(next).length > 0 ? next : undefined });
    setEditing(null);
  };

  const submit = async () => {
    setPending(true);
    setError(null);
    try {
      const tickets = await create(choice);
      onCreated(tickets);
      onClose();
    } catch (err) {
      const changed = ticketRoutingChangedPreview(err);
      if (changed) { setFresh(changed); setAcknowledged(false); }
      else setError(err instanceof Error ? err.message : 'The tickets could not be created.');
    } finally {
      setPending(false);
    }
  };

  const canonical = preview?.canonical === true;
  const routable = !canonical || (!!preview?.routingHash && preview.batches.length > 0);
  const canCreate = preview !== null && !pending && !query.isFetching && editing === null
    && routable && (!routingChanged || acknowledged);

  const overrideForm = (key: string) => (
    <div className="ticket-override">
      <label><span>Override assignment group</span>
        <input value={draft.group} onChange={(event) => setDraft({ ...draft, group: event.target.value })} /></label>
      <label><span>Reason for the override</span>
        <textarea required maxLength={MAX_OVERRIDE_REASON} value={draft.reason}
          onChange={(event) => setDraft({ ...draft, reason: event.target.value })} /></label>
      <p className="panel-caption">{reasonTrimmed.length} of {MAX_OVERRIDE_REASON} characters. The override and reason are recorded on the ticket attempt.</p>
      <div className="button-row">
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setEditing(null)}>Cancel</button>
        <button type="button" className="btn btn-secondary btn-sm" disabled={draftInvalid} aria-label="Apply override"
          onClick={() => setOverride(key, { assignmentGroup: draft.group.trim(), reason: reasonTrimmed })}>Apply override</button>
      </div>
    </div>
  );

  const overrideControl = (key: string, label: string) => editing === key ? overrideForm(key) : (
    <div className="button-row">
      <button type="button" className="btn btn-secondary btn-sm" aria-label={`Override ${label}`} onClick={() => startEdit(key)}>
        {choice.batchOverrides?.[key] ? 'Edit override' : 'Override'}
      </button>
      {choice.batchOverrides?.[key] && (
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setOverride(key, null)}>Remove override</button>
      )}
    </div>
  );

  const unroutableConflict = canonical && preview.unroutable.some((item) => item.bucket === 'CONFLICT');

  return (
    <Dialog isOpen={open} title="Create tickets" onClose={onClose} busy={pending} busyMessage="Creating the tickets…">
      {query.isPending && fresh === null && <p className="muted" role="status">Checking where these tickets would go…</p>}
      {query.isError && fresh === null && <div className="notice error" role="alert">The routing preview could not be loaded.</div>}
      {routingChanged && <div className="notice warning" role="alert">Routing changed; review and confirm again</div>}
      {error && <div className="notice error" role="alert">{error}</div>}
      {preview && !canonical && (
        <p>Ticket routing for this CVE follows the existing behaviour. The tickets go to the active ticketing system with their usual assignment groups.</p>
      )}
      {canonical && preview && (
        <>
          <ul className="ticket-routing-batches">
            {preview.batches.map((batch) => {
              const key = batchOverrideKey(batch.bucket, batch.teamId);
              const name = batch.bucket === 'UNOWNED' ? 'Unowned' : batch.bucket === 'CONFLICT' ? 'Ownership conflict' : batch.teamName ?? 'Team';
              return (
                <li key={key} aria-label={`Routing batch ${name}`}>
                  <dl className="ticket-routing-batch">
                    <dt>Owner team</dt><dd>{name}</dd>
                    <dt>Assignment group</dt><dd>{batch.assignmentGroup ?? 'None'}</dd>
                    <dt>Routing source</dt><dd>{routingSourceLabel(batch.routingSource)}</dd>
                    <dt>Findings</dt><dd>{batch.findingIds.length}</dd>
                  </dl>
                  {overrideControl(key, name)}
                </li>
              );
            })}
          </ul>
          {preview.unroutable.length > 0 && (
            <div className="notice warning" role="status">
              <strong>Cannot be routed automatically</strong>
              <ul>{preview.unroutable.map((item) => <li key={item.findingId}>{item.displayId ?? item.findingId}: {item.reason}</li>)}</ul>
              {unroutableConflict && overrideControl('CONFLICT', 'conflicting findings')}
            </div>
          )}
          {preview.excluded.length > 0 && (
            <>
              <p className="panel-caption">{preview.excluded.length} {preview.excluded.length === 1 ? 'finding' : 'findings'} excluded</p>
              <ul className="panel-caption">{preview.excluded.map((item) => <li key={item.findingId}>{item.displayId ?? item.findingId}: {item.reason}</li>)}</ul>
            </>
          )}
          {routingChanged && (
            <label>
              <input type="checkbox" checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} />
              <span>I have reviewed the updated routing</span>
            </label>
          )}
        </>
      )}
      <div className="button-row">
        <button type="button" className="btn btn-secondary" disabled={pending} onClick={onClose}>Cancel</button>
        <button type="button" className="btn btn-primary" disabled={!canCreate} onClick={() => void submit()}>
          {pending ? 'Creating…' : 'Create ticket'}
        </button>
      </div>
    </Dialog>
  );
}
