import React from 'react';

type SourceLocation = { location: string; line?: number; endLine?: number; offset?: number; additionalContext?: string };
function locations(value: unknown): SourceLocation[] {
  if (!Array.isArray(value)) return [];
  return value.filter((row): row is SourceLocation => Boolean(row && typeof row === 'object'
    && typeof row.location === 'string' && row.location.trim()));
}

/** Declared source text only: never navigate to or execute a path supplied in a CBOM. */
export function SourceLocations({ value }: { value: unknown }) {
  const rows = locations(value);
  if (rows.length === 0) return <p className="panel-caption">No source locations were supplied in this CBOM.</p>;
  return <>
    <p className="panel-caption">Locations declared by the CBOM; not proof of runtime execution.</p>
    <div className="table-scroll"><table className="data-table" aria-label="CBOM source locations">
      <thead><tr><th>Source file</th><th>Line</th><th>Offset</th><th>Context</th></tr></thead>
      <tbody>{rows.map((row, index) => <tr key={`${row.location}:${row.line}:${row.offset}:${index}`}>
        <td><code style={{ overflowWrap: 'anywhere', whiteSpace: 'normal' }}>{row.location}</code></td>
        <td>{Number.isInteger(row.line) && row.line! > 0 ? `${row.line}${Number.isInteger(row.endLine) ? `–${row.endLine}` : ''}` : 'Not supplied'}</td>
        <td>{Number.isInteger(row.offset) && row.offset! >= 0 ? row.offset : 'Not supplied'}</td>
        <td>{typeof row.additionalContext === 'string' ? row.additionalContext : '—'}</td>
      </tr>)}</tbody>
    </table></div>
  </>;
}
