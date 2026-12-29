import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, ApiError, type CbomApplicationDetail, type CbomCryptoFunctionClass, type CbomReadinessLibrary } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { StatCard } from '../../components/StatCard';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { BLOCKER_LABELS, FUNCTION_LABELS, FUNCTION_REPLACEMENTS, formatDate, HNDL_COPY, titleCase } from './labels';
import { ApplicationPqcActions } from './readiness/ApplicationPqcActions';
import { ConfidenceMeter, HndlTag, LibraryStatusCell, NoCryptoEvidenceState, PqcStatePill, StaleEvidenceBanner } from './readiness/ReadinessParts';

const FUNCTIONS: CbomCryptoFunctionClass[] = ['KEY_ESTABLISHMENT', 'SIGNATURE', 'ENCRYPTION', 'HASH_MAC', 'OTHER'];

/** Keep classical weakness and quantum vulnerability separate in the readiness caption. */
function usageSummary(counts: CbomApplicationDetail['functionCounts']): string {
  let quantumVulnerable = 0, weak = 0, hybrid = 0, pqc = 0;
  Object.values(counts).forEach((byClass) => Object.entries(byClass ?? {}).forEach(([cls, n]) => {
    if (cls === 'QUANTUM_VULNERABLE') quantumVulnerable += n;
    else if (cls === 'CLASSICALLY_WEAK') weak += n;
    else if (cls === 'HYBRID') hybrid += n;
    else if (cls === 'PQC') pqc += n;
  }));
  return `${quantumVulnerable} quantum-vulnerable uses · ${weak} classically weak · ${hybrid} hybrid · ${pqc} PQC`;
}

/** NOT_COUNTED covers what a library only offers and the halves of a hybrid: listed, but not a use to act on. */
function classLabel(cls: string): string {
  return cls === 'NOT_COUNTED' ? 'Library offer or hybrid part' : titleCase(cls);
}

function replacement(fn: CbomCryptoFunctionClass, counts: Record<string, number>, preStandard: boolean): string {
  if ((counts.QUANTUM_VULNERABLE ?? 0) + (counts.CLASSICALLY_WEAK ?? 0) > 0) return FUNCTION_REPLACEMENTS[fn];
  if ((counts.UNKNOWN ?? 0) > 0) return 'Classification required';
  if (preStandard && (counts.PQC ?? 0) + (counts.HYBRID ?? 0) > 0) return 'Check for pre-standard algorithms (see Blockers)';
  if (Object.keys(counts).every((cls) => cls === 'NOT_COUNTED')) return 'No use found';
  return 'No change needed';
}

/** Key exchange and signatures side by side, so support for one is not read as support for the other. */
function LibraryFunctions({ library }: { library: CbomReadinessLibrary }) {
  const rows = [['Key exchange', library.keyEstablishment, 'KEY_ESTABLISHMENT'], ['Signatures', library.signature, 'SIGNATURE']] as const;
  return (
    <ul className="panel-caption" style={{ margin: '4px 0 0', paddingLeft: 16, maxWidth: '65ch' }}>
      {rows.map(([label, rating, use]) => rating && <li key={use}>{label}{library.usedFor?.includes(use) ? ' (used here)' : ''}: {rating.reason}</li>)}
    </ul>
  );
}

/** One application's PQC readiness (mock screen 3): state, confidence inputs, functions, libraries, blockers, data lifetime. */
export function ApplicationPqcTab({ assetId }: { assetId: string }) {
  const actor = useActor();
  const canEditLifetime = hasRole(actor, 'TENANT_ADMIN') || hasRole(actor, 'INVENTORY_ADMIN');
  const queryClient = useQueryClient();
  const detailQuery = useQuery({
    queryKey: ['cbom', 'readiness-detail', assetId],
    queryFn: () => api.getCbomApplication(assetId),
    retry: false,
  });
  const profileQuery = useQuery({ queryKey: ['cbom', 'policy-profile'], queryFn: () => api.getCbomPolicyProfile() });
  // null means "not edited": the saved data lifetime shows.
  const [editedYears, setYears] = React.useState<string | null>(null);
  const savedYears = detailQuery.data?.dataSecrecyYears;
  const years = editedYears ?? (savedYears == null ? '' : String(savedYears));
  const saveLifetime = useMutation({
    mutationFn: (value: number | null) => api.putCbomApplicationDataSecrecy(assetId, value),
    onSuccess: (detail) => {
      queryClient.setQueryData(['cbom', 'readiness-detail', assetId], detail);
      setYears(null);
      void queryClient.invalidateQueries({ queryKey: ['cbom', 'readiness'] });
      void queryClient.invalidateQueries({ queryKey: ['cbom', 'readiness-summary'] });
    },
  });

  const reread = useMutation({
    mutationFn: (file: File) => api.rereadCbom(assetId, file),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['cbom', 'readiness-detail', assetId] });
      void queryClient.invalidateQueries({ queryKey: ['cbom', 'readiness'] });
      void queryClient.invalidateQueries({ queryKey: ['cbom', 'readiness-summary'] });
    },
  });

  const notFound = detailQuery.error instanceof ApiError && detailQuery.error.status === 404;
  const detail = detailQuery.data;
  const preStandard = detail?.blockers.some((blocker) => blocker.kind === 'PRE_STANDARD_PQC') ?? false;
  const state = detailQuery.isPending ? 'pending' : notFound ? 'empty' : detailQuery.isError ? 'error' : 'ready';

  return (
    <AsyncSection state={state} loadingLabel="Loading PQC readiness…" errorMessage="PQC readiness could not be loaded."
      onRetry={() => void detailQuery.refetch()} retryLabel="Retry PQC readiness" retrying={detailQuery.isFetching}
      emptyMessage="PQC readiness has not been computed for this application yet. It appears after its first CBOM or SBOM is ingested, or after the nightly run.">
      {detail && (
        <div className="cbom-overview">
          <StaleEvidenceBanner freshnessDays={detail.freshnessDays} maxAgeDays={profileQuery.data?.maxEvidenceAgeDays} />
          <div className="cbom-stat-grid" style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 12 }}>
            <div className="stat-card stat-neutral">
              <div className="stat-title-row"><div className="stat-title">Readiness</div></div>
              <div className="stat-value"><PqcStatePill state={detail.application.state} /></div>
              <div className="stat-caption">{usageSummary(detail.functionCounts)}</div>
              {detail.application.hndlExposed && <div className="stat-caption"><HndlTag exposed /> {HNDL_COPY}</div>}
            </div>
            <div className="stat-card stat-neutral">
              <div className="stat-title-row"><div className="stat-title">Confidence</div></div>
              <div className="stat-value"><ConfidenceMeter confidence={detail.application.confidence} detail={detail} /></div>
              <div className="stat-caption">Completeness {detail.completeness}% ·{' '}
                {detail.freshnessDays == null ? 'No CBOM' : `Fresh (${detail.freshnessDays} d)`} · Coverage {detail.coverage}%</div>
            </div>
            <div className="stat-card stat-neutral">
              <div className="stat-title-row"><div className="stat-title">Next deadline</div></div>
              <div className="stat-value">{formatDate(detail.application.nextDeadline)}</div>
              <div className="stat-caption">{detail.application.nextDeadline ? (detail.profileId ? `${detail.profileId} v${detail.profileVersion}` : '') : 'Nothing due'}</div>
            </div>
            <StatCard title="Blockers" value={detail.blockers.length} tone={detail.blockers.length > 0 ? 'warn' : 'neutral'}
              caption={detail.blockers.length === 0 ? 'None' : 'Listed below'} />
          </div>

          {detail.application.state === 'NO_CRYPTO_EVIDENCE' && <NoCryptoEvidenceState reason={detail.application.noEvidenceReason} />}

          {detail.blockers.length > 0 && (
            <section className="panel" aria-labelledby="pqc-blockers-heading">
              <h4 id="pqc-blockers-heading">Blockers</h4>
              <ul className="cbom-finding-list">
                {detail.blockers.map((blocker, index) => (
                  <li key={`${blocker.kind}-${index}`}><strong>{BLOCKER_LABELS[blocker.kind] ?? titleCase(blocker.kind)}:</strong> {blocker.detail}</li>
                ))}
              </ul>
              {canEditLifetime && detail.blockers.some((blocker) => blocker.kind === 'PROTOCOL_DETAILS_NOT_CAPTURED') && (
                <label className="form-field">
                  <span>Re-read the original CBOM file (it must be the exact file that was ingested)</span>
                  <input type="file" accept=".json,.xml" aria-label="Original CBOM file" disabled={reread.isPending}
                    onChange={(event) => { const file = event.target.files?.[0]; if (file) reread.mutate(file); event.target.value = ''; }} />
                </label>
              )}
              {reread.isPending && <p className="panel-caption" role="status">Reading the file…</p>}
              {reread.isError && <p className="form-error" role="alert">{reread.error instanceof Error ? reread.error.message : 'The file could not be read.'}</p>}
            </section>
          )}
          {reread.isSuccess && (
            <p className="form-success" role="status">
              {reread.data.outcome === 'REREAD' ? 'The file was read again and readiness was updated.' : 'This file was already read with all its details.'}
            </p>
          )}

          {detail.application.state !== 'NO_CRYPTO_EVIDENCE' && (
            <section className="panel" aria-labelledby="pqc-functions-heading">
              <h4 id="pqc-functions-heading">By function</h4>
              <div className="table-scroll">
                <table className="data-table">
                  <thead><tr><th>Function</th><th>Uses</th><th>Found</th><th>Recommended replacement</th></tr></thead>
                  <tbody>
                    {FUNCTIONS.filter((fn) => detail.functionCounts[fn]).map((fn) => {
                      const counts = detail.functionCounts[fn] ?? {};
                      const vulnerable = (counts.QUANTUM_VULNERABLE ?? 0) + (counts.CLASSICALLY_WEAK ?? 0);
                      return (
                        <tr key={fn}>
                          <td><strong>{FUNCTION_LABELS[fn] ?? titleCase(fn)}</strong></td>
                          <td>{vulnerable}</td>
                          <td>{replacement(fn, counts, preStandard) === 'No change needed' && <span aria-hidden="true">✓ </span>}{Object.entries(counts).map(([cls, n]) => `${classLabel(cls)} ${n}`).join(' · ')}</td>
                          <td>{replacement(fn, counts, preStandard)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 3fr) minmax(0, 2fr)', gap: 12, alignItems: 'start' }}>
          <section className="panel" aria-labelledby="pqc-libraries-heading">
            <h4 id="pqc-libraries-heading">Crypto libraries (from SBOM)</h4>
            {detail.libraries.length === 0 ? <p className="panel-caption">No catalogued cryptographic library is listed in this application's SBOM.</p> : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead><tr><th>Library</th><th>Version</th><th>PQC support / source usage</th></tr></thead>
                  <tbody>
                    {detail.libraries.map((library) => (
                      <tr key={`${library.library}-${library.version}`}>
                        <td>{library.library}</td><td>{library.version ?? '—'}</td>
                        <td title={library.reason}><LibraryStatusCell status={library.status} />{library.readyVersion && <> · PQC-ready from <span>{library.readyVersion}</span></>}{(library.keyEstablishment || library.signature) && <LibraryFunctions library={library} />}{library.status === 'USAGE_ASSESSED' && <p className="panel-caption" style={{ maxWidth: '65ch', overflowWrap: 'anywhere' }}>{library.reason}</p>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel" aria-labelledby="pqc-evidence-heading">
            <h4 id="pqc-evidence-heading">Evidence sources</h4>
            <dl className="cbom-definition-list">
              <dt>Active CBOMs</dt><dd>{detail.sourceBomIds.length}</dd>
              <dt>Newest CBOM</dt><dd>{formatDate(detail.newestCbomAt)}</dd>
              <dt>Data lifetime</dt>
              <dd>
                {canEditLifetime ? (
                  <form onSubmit={(event) => { event.preventDefault(); saveLifetime.mutate(years === '' ? null : Number(years)); }}>
                    <label>Years the data must stay secret{' '}
                      <input type="number" min={0} max={100} value={years} onChange={(event) => setYears(event.target.value)} style={{ width: 80 }} />
                    </label>{' '}
                    <button type="submit" className="btn btn-secondary btn-sm" disabled={saveLifetime.isPending}>Save</button>
                    {saveLifetime.isError && <span className="notice error" role="alert">{(saveLifetime.error as Error).message}</span>}
                  </form>
                ) : detail.dataSecrecyYears == null ? 'Not set' : `${detail.dataSecrecyYears} years`}
              </dd>
            </dl>
          </section>
          </div>

          <ApplicationPqcActions assetId={assetId} hasCbom={detail.sourceBomIds.length > 0} />

        </div>
      )}
    </AsyncSection>
  );
}
