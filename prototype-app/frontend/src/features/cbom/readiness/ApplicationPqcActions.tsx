import React from 'react';
import { useMutation } from '@tanstack/react-query';
import { api } from '../../../api/client';

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

type Download = { kind: 'cbom' } | { kind: 'report'; format: 'json' | 'csv' | 'html' | 'pdf' };

/** Export the merged CBOM or a readiness report; the report's checksum is shown so a copy can be checked later. */
export function ApplicationPqcActions({ assetId, hasCbom }: { assetId: string; hasCbom: boolean }) {
  const [message, setMessage] = React.useState<{ tone: 'success' | 'error'; text: string } | null>(null);
  const download = useMutation({
    mutationFn: (request: Download) => request.kind === 'cbom'
      ? api.downloadCbomApplicationExport(assetId)
      : api.downloadCbomApplicationReport(assetId, request.format),
    onSuccess: (file) => {
      saveBlob(file.blob, file.filename);
      setMessage({ tone: 'success', text: file.checksum ? `Downloaded ${file.filename}. Checksum ${file.checksum}.` : `Downloaded ${file.filename}.` });
    },
    onError: (error: Error) => setMessage({ tone: 'error', text: error.message }),
  });
  return (
    <section aria-label="Export">
      <div className="cbom-report-actions">
        <button type="button" className="btn btn-secondary btn-sm" disabled={!hasCbom || download.isPending}
          onClick={() => download.mutate({ kind: 'cbom' })}>Export CBOM</button>
        {(['json', 'html', 'csv', 'pdf'] as const).map((format) => (
          <button key={format} type="button" className="btn btn-secondary btn-sm" disabled={download.isPending}
            onClick={() => download.mutate({ kind: 'report', format })}>Readiness report ({format.toUpperCase()})</button>
        ))}
      </div>
      {!hasCbom && <p className="panel-caption">Export needs at least one active CBOM.</p>}
      {message && <div className={`notice ${message.tone}`} role={message.tone === 'error' ? 'alert' : 'status'}>{message.text}</div>}
    </section>
  );
}
