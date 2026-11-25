import { api } from '../../api/client';
import { ManualAssignmentDialogBase } from './ManualAssignmentDialog';
import { occurrenceErrorText } from './occurrenceErrors';
import type { OccurrenceKind } from './occurrenceTypes';

/**
 * Assigns an owner team to one BOM or CBOM occurrence (Phase 0B §3.7). The assignment is a claim on this occurrence only;
 * sibling occurrences of the package keep their owner. A wrapper over the shared manual-assignment dialog.
 */
export function AssignOccurrenceOwnerDialog({ kind, rowId, rowLabel, isOpen, onClose, onAssigned }: {
  kind: OccurrenceKind; rowId: string; rowLabel: string; isOpen: boolean; onClose: () => void; onAssigned: () => void;
}) {
  return (
    <ManualAssignmentDialogBase
      isOpen={isOpen} onClose={onClose} onAssigned={onAssigned} noun="occurrence" errorText={occurrenceErrorText}
      intro={<>Assign an owner team to <strong>{rowLabel}</strong>. This applies to this occurrence only, not every occurrence of this package.</>}
      preview={(teamId) => api.previewOccurrenceAssignment(kind, rowId, teamId)}
      assign={(body, idempotencyKey) => api.assignOccurrenceOwner(kind, rowId, body, idempotencyKey)}
      invalidate={[['inventory-components'], ['cbom-inventory']]}
    />
  );
}
