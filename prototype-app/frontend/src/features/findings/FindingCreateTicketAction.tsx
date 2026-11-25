import React from 'react';
import { useActor } from '../auth/context';
import { FindingTicketDialog } from './FindingTicketDialog';
import { canCreateFindingTicket } from './ticketRouting';

/** "Create ticket" for an open finding that has none yet; only for roles the server accepts for ticketing. */
export function FindingCreateTicketAction({ findingId, status, incidentId, onCreated }: {
  findingId: string; status: string; incidentId?: string | null; onCreated: () => void;
}) {
  const actor = useActor();
  const [open, setOpen] = React.useState(false);
  if (!canCreateFindingTicket(actor, status, incidentId)) return null;
  return (
    <>
      <button type="button" className="fd3-action-btn" onClick={() => setOpen(true)}>Create ticket</button>
      <FindingTicketDialog findingId={findingId} isOpen={open} onClose={() => setOpen(false)} onCreated={onCreated} />
    </>
  );
}
