import { useQuery, useQueryClient } from '@tanstack/react-query';
import React from 'react';
import { api, type CryptoLibraryCatalogEntry, type CryptoLibraryConditionStatus, type CryptoLibraryFunctionSupport, type CryptoLibraryOverrideEvidence, type CryptoLibraryOverrideStatus } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { useActor } from '../auth/context';
import { hasRole } from '../auth/roles';
import { formatDate, OVERRIDE_LABELS } from './labels';

type Row = {
  purlName: string; status: CryptoLibraryOverrideStatus; note: string;
  mlKemMinVersion: string; mlDsaMinVersion: string; slhDsaMinVersion: string; hybridTlsMinVersion: string;
  sourceUrl: string; scope: string; reviewedAt: string; condition: string; conditionStatus: CryptoLibraryConditionStatus | '';
};

const VERSION_FIELDS = [
  { key: 'mlKemMinVersion', label: 'ML-KEM from' },
  { key: 'mlDsaMinVersion', label: 'ML-DSA from' },
  { key: 'slhDsaMinVersion', label: 'SLH-DSA from' },
  { key: 'hybridTlsMinVersion', label: 'Hybrid TLS from' },
] as const;

const CONDITION_LABELS: Record<CryptoLibraryConditionStatus, string> = {
  NOT_APPLICABLE: 'No condition', MET: 'Condition met', NOT_MET: 'Condition not met', UNKNOWN: 'Not checked',
};

const EMPTY_ROW: Row = {
  purlName: '', status: 'PQC_READY', note: '', mlKemMinVersion: '', mlDsaMinVersion: '', slhDsaMinVersion: '', hybridTlsMinVersion: '',
  sourceUrl: '', scope: '', reviewedAt: '', condition: '', conditionStatus: '',
};

/** The package name an override uses for a catalog library: the purl namespace/name, else the CPE product. */
function catalogPackage(entry: CryptoLibraryCatalogEntry): string {
  return entry.purlName ?? entry.cpeProduct ?? entry.libraryKey;
}

function versionOrNull(row: Row, key: typeof VERSION_FIELDS[number]['key']): string | null {
  return row[key].trim() || null;
}

/** What the row says about its evidence; null when it says nothing or the status needs none. */
function evidenceOf(row: Row): CryptoLibraryOverrideEvidence | null {
  if (row.status !== 'PQC_READY') return null;
  const evidence = {
    sourceUrl: row.sourceUrl.trim() || null, scope: row.scope.trim() || null, reviewedAt: row.reviewedAt || null,
    condition: row.condition.trim() || null, conditionStatus: row.conditionStatus || null,
  };
  return Object.values(evidence).some((value) => value !== null) ? evidence : null;
}

/** What a PQC-ready row still misses before readiness counts it. The backend applies the same rule. */
function missingEvidence(row: Row): string[] {
  const missing: string[] = [];
  if (!VERSION_FIELDS.some(({ key }) => row[key].trim())) missing.push('a first supporting version');
  if (!/^https:\/\/\S/i.test(row.sourceUrl.trim())) missing.push('an https source');
  if (!row.scope.trim()) missing.push('the algorithms and operations');
  if (!row.reviewedAt) missing.push('a review date');
  if (row.conditionStatus === 'MET' && !row.condition.trim()) missing.push('the build condition that is met');
  else if (row.conditionStatus !== 'MET' && row.conditionStatus !== 'NOT_APPLICABLE') missing.push('a build condition that is met, or "No condition"');
  return missing;
}

/** Without a first version, the catalog still says whether the function is missing, not relevant or unchecked. */
const NO_VERSION: Record<CryptoLibraryFunctionSupport, string> = {
  SUPPORTED: '—', UNSUPPORTED: 'No support', UNKNOWN: 'Not known', NOT_APPLICABLE: 'Not applicable',
};

function limits({ capabilities }: CryptoLibraryCatalogEntry): string | null {
  if (!capabilities) return null;
  return [capabilities.parameterSets && `Limited to ${capabilities.parameterSets}.`,
    capabilities.condition && `${CONDITION_LABELS[capabilities.conditionStatus]}: ${capabilities.condition}.`].filter(Boolean).join(' ') || null;
}

function support(entry: CryptoLibraryCatalogEntry, version: string | null, use: 'keyEstablishment' | 'signature'): string {
  if (entry.assessmentScope === 'CONTEXT_REQUIRED') return 'Usage evidence required';
  if (!entry.pqcSupported) return 'No support';
  if (entry.versionScheme === 'NONE') return version ? 'Supported (unversioned)' : '—';
  if (version) return `${version}+`;
  return NO_VERSION[entry.capabilities?.[use] ?? 'SUPPORTED'];
}

/** The platform's crypto library catalog (read-only) and this workspace's overrides for in-house forks. */
export function LibraryOverridesPanel() {
  const actor = useActor();
  const isTenantAdmin = hasRole(actor, 'TENANT_ADMIN');
  const client = useQueryClient();
  const query = useQuery({ queryKey: ['cbom-library-overrides'], queryFn: () => api.getCryptoLibraryOverrides() });
  // Edits start from the saved overrides; null means "not edited", so the saved list shows.
  const [edited, setRows] = React.useState<Row[] | null>(null);
  const saved: Row[] | undefined = query.data?.overrides.map((override) => ({
    purlName: override.purlName, status: override.status, note: override.note ?? '',
    mlKemMinVersion: override.mlKemMinVersion ?? '', mlDsaMinVersion: override.mlDsaMinVersion ?? '',
    slhDsaMinVersion: override.slhDsaMinVersion ?? '', hybridTlsMinVersion: override.hybridTlsMinVersion ?? '',
    sourceUrl: override.evidence?.sourceUrl ?? '', scope: override.evidence?.scope ?? '', reviewedAt: override.evidence?.reviewedAt ?? '',
    condition: override.evidence?.condition ?? '', conditionStatus: override.evidence?.conditionStatus ?? '',
  }));
  const rows = edited ?? saved ?? null;
  const [busy, setBusy] = React.useState(false);
  const [message, setMessage] = React.useState<{ tone: 'success' | 'error'; text: string } | null>(null);

  function update(index: number, change: Partial<Row>) {
    setRows((current) => (current ?? saved ?? []).map((row, at) => (at === index ? { ...row, ...change } : row)));
  }

  /** Starts an override from a catalog library: its package name and the catalog's own versions are filled in. */
  function overrideFromCatalog(entry: CryptoLibraryCatalogEntry) {
    const name = catalogPackage(entry).toLowerCase();
    setRows((current) => {
      const list = current ?? saved ?? [];
      if (list.some((row) => row.purlName.trim().toLowerCase() === name)) return list;
      return [...list, { ...EMPTY_ROW, purlName: name, mlKemMinVersion: entry.mlKemMinVersion ?? '', mlDsaMinVersion: entry.mlDsaMinVersion ?? '',
        slhDsaMinVersion: entry.slhDsaMinVersion ?? '', hybridTlsMinVersion: entry.hybridTlsMinVersion ?? '' }];
    });
  }

  async function save() {
    if (!rows) return;
    setBusy(true);
    setMessage(null);
    try {
      await api.putCryptoLibraryOverrides(rows.filter((row) => row.purlName.trim())
        .map((row) => ({
          purlName: row.purlName.trim(), status: row.status, note: row.note.trim() || null,
          mlKemMinVersion: versionOrNull(row, 'mlKemMinVersion'), mlDsaMinVersion: versionOrNull(row, 'mlDsaMinVersion'),
          slhDsaMinVersion: versionOrNull(row, 'slhDsaMinVersion'), hybridTlsMinVersion: versionOrNull(row, 'hybridTlsMinVersion'),
          evidence: evidenceOf(row),
        })));
      setMessage({ tone: 'success', text: 'Library overrides saved. Readiness uses them from the next recompute.' });
      setRows(null);
      await client.invalidateQueries({ queryKey: ['cbom-library-overrides'] });
    } catch (failure) {
      setMessage({ tone: 'error', text: failure instanceof Error ? failure.message : 'The overrides could not be saved.' });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel cbom-library-overrides-panel">
      <div className="panel-header">
        <h3>Crypto library catalog</h3>
        <span className="panel-caption">First versions with post-quantum algorithms, maintained by the platform</span>
      </div>
      <AsyncSection state={query.isPending ? 'pending' : query.isError ? 'error' : 'ready'} loadingLabel="Loading library catalog…"
        errorMessage="The crypto library catalog could not be loaded." onRetry={() => void query.refetch()} retryLabel="Retry library catalog">
        {query.data && (
          <>
            <table className="data-table">
              <thead><tr><th>Library</th><th>Package</th><th>ML-KEM</th><th>ML-DSA</th><th>SLH-DSA</th><th>Hybrid TLS</th><th>Reviewed</th>{isTenantAdmin && <th><span className="ui2-sr-only">Action</span></th>}</tr></thead>
              <tbody>
                {query.data.catalog.map((entry) => (
                  <tr key={entry.libraryKey}>
                    <td><a href={entry.sourceUrl} target="_blank" rel="noreferrer">{entry.displayName}</a>{entry.note && <div className="panel-caption">{entry.note}</div>}{limits(entry) && <div className="panel-caption">{limits(entry)}</div>}</td>
                    <td><code>{entry.purlType ? `${entry.purlType}/${entry.purlName}` : entry.cpeProduct}</code></td>
                    <td>{support(entry, entry.mlKemMinVersion, 'keyEstablishment')}</td>
                    <td>{support(entry, entry.mlDsaMinVersion, 'signature')}</td>
                    <td>{support(entry, entry.slhDsaMinVersion, 'signature')}</td>
                    <td>{support(entry, entry.hybridTlsMinVersion, 'keyEstablishment')}</td>
                    <td>{formatDate(entry.reviewedAt)}</td>
                    {isTenantAdmin && (
                      <td>
                        <button type="button" className="button button-secondary" disabled={busy}
                          aria-label={`Override ${entry.displayName}`} onClick={() => overrideFromCatalog(entry)}>Override</button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
            <h4 style={{ marginBottom: 4 }}>Your overrides</h4>
            <p className="panel-caption" style={{ marginTop: 0 }}>
              For in-house forks, or a catalog library you ship differently (use Override in the table above). The package is the purl namespace and name, for example <code>org.example/crypto-fork</code>. Key exchange (ML-KEM or hybrid TLS) and signatures (ML-DSA or SLH-DSA) count separately, each from its own first version.
              A PQC-ready override counts towards readiness only with its evidence: where the claim comes from, what it covers, when you checked it and any build condition.
            </p>
            {rows && rows.length === 0 && <p className="panel-caption">No overrides.</p>}
            <datalist id="cbom-library-packages">
              {query.data.catalog.map((entry) => <option key={entry.libraryKey} value={catalogPackage(entry)}>{entry.displayName}</option>)}
            </datalist>
            {rows && rows.map((row, index) => {
              const match = query.data.catalog.find((entry) => catalogPackage(entry).toLowerCase() === row.purlName.trim().toLowerCase());
              return (
                <div key={index} className="form-row" style={{ display: 'grid', gap: 6, marginBottom: 12 }}>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <input aria-label={`Override ${index + 1} package`} list="cbom-library-packages" value={row.purlName} disabled={!isTenantAdmin || busy}
                      onChange={(event) => update(index, { purlName: event.target.value })} placeholder="namespace/name" />
                    <select aria-label={`Override ${index + 1} status`} value={row.status} disabled={!isTenantAdmin || busy}
                      onChange={(event) => update(index, { status: event.target.value as CryptoLibraryOverrideStatus })}>
                      {(Object.keys(OVERRIDE_LABELS) as CryptoLibraryOverrideStatus[]).map((status) => (
                        <option key={status} value={status}>{OVERRIDE_LABELS[status]}</option>
                      ))}
                    </select>
                    <input aria-label={`Override ${index + 1} note`} value={row.note} disabled={!isTenantAdmin || busy}
                      onChange={(event) => update(index, { note: event.target.value })} placeholder="Note" />
                    {isTenantAdmin && (
                      <button type="button" className="button button-secondary" disabled={busy}
                        onClick={() => setRows((current) => (current ?? saved ?? []).filter((_, at) => at !== index))}>Remove</button>
                    )}
                  </div>
                  {row.status === 'PQC_READY' && (
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      {VERSION_FIELDS.map(({ key, label }) => (
                        <label key={key} style={{ display: 'grid', gap: 2, flex: '1 1 140px' }}>
                          <span className="panel-caption">{label}</span>
                          <input aria-label={`Override ${index + 1} ${label}`} value={row[key]} disabled={!isTenantAdmin || busy}
                            onChange={(event) => update(index, { [key]: event.target.value })} placeholder="any version" />
                        </label>
                      ))}
                    </div>
                  )}
                  {row.status === 'PQC_READY' && (
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <label style={{ display: 'grid', gap: 2, flex: '2 1 220px' }}>
                        <span className="panel-caption">Source (https link)</span>
                        <input type="url" aria-label={`Override ${index + 1} source`} value={row.sourceUrl} maxLength={500} disabled={!isTenantAdmin || busy}
                          onChange={(event) => update(index, { sourceUrl: event.target.value })} placeholder="https://" />
                      </label>
                      <label style={{ display: 'grid', gap: 2, flex: '2 1 220px' }}>
                        <span className="panel-caption">Algorithms and operations</span>
                        <input aria-label={`Override ${index + 1} algorithms and operations`} value={row.scope} maxLength={500} disabled={!isTenantAdmin || busy}
                          onChange={(event) => update(index, { scope: event.target.value })} placeholder="ML-KEM-768 key exchange" />
                      </label>
                      <label style={{ display: 'grid', gap: 2, flex: '1 1 140px' }}>
                        <span className="panel-caption">Reviewed on</span>
                        <input type="date" aria-label={`Override ${index + 1} review date`} value={row.reviewedAt} disabled={!isTenantAdmin || busy}
                          onChange={(event) => update(index, { reviewedAt: event.target.value })} />
                      </label>
                      <label style={{ display: 'grid', gap: 2, flex: '1 1 160px' }}>
                        <span className="panel-caption">Build condition</span>
                        <select aria-label={`Override ${index + 1} condition status`} value={row.conditionStatus} disabled={!isTenantAdmin || busy}
                          onChange={(event) => update(index, { conditionStatus: event.target.value as Row['conditionStatus'] })}>
                          <option value="">Not stated</option>
                          {(Object.keys(CONDITION_LABELS) as CryptoLibraryConditionStatus[]).map((status) => (
                            <option key={status} value={status}>{CONDITION_LABELS[status]}</option>
                          ))}
                        </select>
                      </label>
                      {row.conditionStatus !== '' && row.conditionStatus !== 'NOT_APPLICABLE' && (
                        <label style={{ display: 'grid', gap: 2, flex: '2 1 220px' }}>
                          <span className="panel-caption">Which condition</span>
                          <input aria-label={`Override ${index + 1} condition`} value={row.condition} maxLength={500} disabled={!isTenantAdmin || busy}
                            onChange={(event) => update(index, { condition: event.target.value })} placeholder="built with the oqs provider" />
                        </label>
                      )}
                    </div>
                  )}
                  {row.status === 'PQC_READY' && missingEvidence(row).length > 0 && (
                    <p className="panel-caption" style={{ margin: 0 }}>
                      <strong>Marked by you; not independently verified.</strong> Readiness does not count it yet. Missing: {missingEvidence(row).join(', ')}.
                    </p>
                  )}
                  {match && (
                    <p className="panel-caption" style={{ margin: 0 }}>
                      Catalog: {match.displayName} — ML-KEM {support(match, match.mlKemMinVersion, 'keyEstablishment')}, ML-DSA {support(match, match.mlDsaMinVersion, 'signature')},
                      SLH-DSA {support(match, match.slhDsaMinVersion, 'signature')}, Hybrid TLS {support(match, match.hybridTlsMinVersion, 'keyEstablishment')}.
                    </p>
                  )}
                </div>
              );
            })}
            {isTenantAdmin ? (
              <div className="button-row" style={{ marginTop: 8 }}>
                <button type="button" className="button button-secondary" disabled={busy}
                  onClick={() => setRows((current) => [...(current ?? saved ?? []), EMPTY_ROW])}>Add override</button>
                <button type="button" className="button button-primary" disabled={busy} onClick={() => void save()}>Save overrides</button>
              </div>
            ) : <p className="panel-caption">Only a tenant administrator can change overrides.</p>}
            {message && <p className={message.tone === 'error' ? 'form-error' : 'form-success'} role={message.tone === 'error' ? 'alert' : 'status'}>{message.text}</p>}
          </>
        )}
      </AsyncSection>
    </div>
  );
}
