import type { CbomApplicationReadiness } from '../../../api/client';
import { PQC_STATE_LABELS } from '../labels';

function csvCell(value: unknown): string {
  const text = value == null ? '' : String(value);
  // A leading formula character is neutralised so the export cannot run as a spreadsheet formula.
  const safe = /^[=+\-@]/.test(text) ? `'${text}` : text;
  return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

export function readinessCsv(rows: CbomApplicationReadiness[]): string {
  const header = ['Application', 'Identifier', 'Criticality', 'Owner', 'Readiness', 'Confidence', 'Key exchange vulnerable',
    'Signatures vulnerable', 'HNDL', 'Libraries', 'Next deadline'];
  const lines = rows.map((row) => [row.name, row.identifier, row.criticality, row.ownerTeamName, PQC_STATE_LABELS[row.state],
    `${row.confidence}%`, row.vulnerableKeyEstablishment, row.vulnerableSignature, row.hndlExposed ? 'yes' : 'no',
    row.libraryStatus, row.nextDeadline].map(csvCell).join(','));
  return [header.join(','), ...lines].join('\n');
}
