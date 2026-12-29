import { SourceLocations } from './SourceLocations';
import { useQuery } from '@tanstack/react-query';
import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { pathForCbomComponent, pathForFindingDetail } from '../../app/routes';
import { api } from '../../api/client';
import { AsyncSection } from '../../components/AsyncSection';
import { timeAgo } from '../../lib/time';
import { CbomBlastRadius } from './CbomBlastRadius';
import { assuranceLabel, formatDate, presenceLabel, severityBadgeClass, titleCase } from './labels';
import type { CbomComponentDetail } from './types';

type Tab = 'overview' | 'findings' | 'evidence' | 'relationships';

type AssetKind = 'ALGORITHM' | 'CERTIFICATE' | 'PROTOCOL' | 'RELATED_CRYPTO_MATERIAL' | 'LIBRARY';
type CryptoField = {
  label: string;
  /** The asset types this field always applies to; it shows "—" there when the CBOM does not declare it. */
  core?: AssetKind[];
  value: (d: CbomComponentDetail) => unknown;
};

const prop = (d: CbomComponentDetail, key: string): unknown => d.properties[key];
const list = (value: unknown): string | null => Array.isArray(value) && value.length > 0 ? value.join(', ') : null;
const bits = (value: unknown): string | null => value == null ? null : `${value} bits`;

type CipherSuite = { name?: string | null; algorithms?: string[]; identifiers?: string[]; tlsGroups?: string[]; tlsSignatureSchemes?: string[] };
type IkeMethod = string | { name?: string; keyLength?: number; group?: number; algorithm?: string };

/** Every value the suites list for one field, once. */
function suiteOptions(value: unknown, field: 'tlsGroups' | 'tlsSignatureSchemes'): string | null {
  if (!Array.isArray(value)) return null;
  return [...new Set((value as CipherSuite[]).flatMap((suite) => suite[field] ?? []))].join(', ') || null;
}

function ikeMethods(value: unknown, kind: string): string | null {
  const methods = (value as Record<string, IkeMethod[]> | null | undefined)?.[kind];
  if (!Array.isArray(methods)) return null;
  return methods.map((method) => typeof method === 'string' ? method
    : [method.name ?? (method.group == null ? method.algorithm : `Group ${method.group}`), method.keyLength && `${method.keyLength} bits`].filter(Boolean).join(', '))
    .filter(Boolean).join('; ') || null;
}

function cipherSuites(value: unknown): string | null {
  if (!Array.isArray(value) || value.length === 0) return null;
  return (value as CipherSuite[]).map((suite) => suite.name || (suite.algorithms ?? []).join(' + ')).filter(Boolean).join('; ') || null;
}

/**
 * Cryptographic properties as the CBOM declares them, grouped by what each asset type can carry. A field marked `core`
 * always shows for those types ("—" when not declared); any other field shows only when the CBOM gives a value, so a hash
 * is not listed with a curve and a key slot is not listed with a mode.
 */
const CRYPTO_FIELDS: CryptoField[] = [
  { label: 'Primitive / algorithm', core: ['ALGORITHM'], value: (d) => d.component.primitive },
  { label: 'Parameter set', core: ['ALGORITHM'], value: (d) => prop(d, 'parameterSetIdentifier') },
  { label: 'Mode', value: (d) => prop(d, 'mode') },
  { label: 'Padding', value: (d) => prop(d, 'padding') },
  { label: 'Curve', value: (d) => d.component.curve },
  { label: 'Algorithm family', value: (d) => prop(d, 'algorithmFamily') },
  { label: 'Cryptographic functions', core: ['ALGORITHM'], value: (d) => list(prop(d, 'cryptoFunctions')) },
  { label: 'Classical security level', core: ['ALGORITHM'], value: (d) => bits(prop(d, 'classicalSecurityLevel')) },
  { label: 'NIST quantum security level', value: (d) => prop(d, 'nistQuantumSecurityLevel') },
  { label: 'OID', value: (d) => prop(d, 'oid') },
  { label: 'Execution environment', value: (d) => prop(d, 'executionEnvironment') },
  { label: 'Implementation platform', value: (d) => prop(d, 'implementationPlatform') },
  { label: 'Certification level', value: (d) => list(prop(d, 'certificationLevels')) },
  { label: 'Protocol type', core: ['PROTOCOL'], value: (d) => d.component.assetType === 'PROTOCOL' ? prop(d, 'componentType') : null },
  { label: 'Protocol version', core: ['PROTOCOL'], value: (d) => d.component.protocolVersion },
  { label: 'Cipher suites', value: (d) => cipherSuites(prop(d, 'cipherSuites')) },
  { label: 'TLS groups offered', value: (d) => suiteOptions(prop(d, 'cipherSuites'), 'tlsGroups') },
  { label: 'TLS signature schemes offered', value: (d) => suiteOptions(prop(d, 'cipherSuites'), 'tlsSignatureSchemes') },
  { label: 'IKE key exchange offered', value: (d) => ikeMethods(prop(d, 'ikev2TransformTypes'), 'ke') },
  { label: 'IKE authentication offered', value: (d) => ikeMethods(prop(d, 'ikev2TransformTypes'), 'auth') },
  { label: 'IKE encryption offered', value: (d) => ikeMethods(prop(d, 'ikev2TransformTypes'), 'encr') },
  { label: 'Material type', core: ['RELATED_CRYPTO_MATERIAL'], value: (d) => d.component.assetType === 'RELATED_CRYPTO_MATERIAL' ? prop(d, 'componentType') : null },
  { label: 'Identifier', value: (d) => prop(d, 'materialId') },
  { label: 'Key size', core: ['RELATED_CRYPTO_MATERIAL'], value: (d) => d.component.keySize == null ? null : `${d.component.keySize} bits` },
  { label: 'Format', core: ['RELATED_CRYPTO_MATERIAL'], value: (d) => prop(d, 'format') },
  { label: 'Algorithm', core: ['RELATED_CRYPTO_MATERIAL'], value: (d) => prop(d, 'algorithmRefName') },
  { label: 'Custody / storage', core: ['RELATED_CRYPTO_MATERIAL'], value: (d) => d.component.storageLocation },
  { label: 'Transmission', value: (d) => prop(d, 'transmission') },
  { label: 'Sensitivity', value: (d) => prop(d, 'sensitivity') },
  { label: 'Used in', value: (d) => prop(d, 'usedIn') },
  { label: 'Subject', core: ['CERTIFICATE'], value: (d) => prop(d, 'subject') },
  { label: 'Issuer', core: ['CERTIFICATE'], value: (d) => prop(d, 'issuer') },
  { label: 'Serial number', value: (d) => prop(d, 'serialNumber') },
  { label: 'Signature algorithm', core: ['CERTIFICATE'], value: (d) => d.component.assetType === 'CERTIFICATE' ? prop(d, 'algorithmRefName') : null },
  { label: 'Certificate format', value: (d) => prop(d, 'certificateFormat') },
  { label: 'Not before', core: ['CERTIFICATE'], value: (d) => prop(d, 'notBefore') },
  { label: 'Not after', core: ['CERTIFICATE'], value: (d) => d.component.notAfter },
  { label: 'Library', core: ['LIBRARY'], value: (d) => prop(d, 'libraryPurl') },
  { label: 'Library version', core: ['LIBRARY'], value: (d) => prop(d, 'libraryVersion') },
  { label: 'Cryptographic function class', value: (d) => prop(d, 'cryptoFunctionClass') == null ? null : titleCase(String(prop(d, 'cryptoFunctionClass'))) },
  { label: 'Quantum class', value: (d) => prop(d, 'quantumClass') == null ? null : titleCase(String(prop(d, 'quantumClass'))) },
];

function visibleFields(d: CbomComponentDetail) {
  const kind = d.component.assetType as AssetKind;
  return CRYPTO_FIELDS.map((field) => ({ field, value: field.value(d) }))
    .filter(({ field, value }) => (field.core?.includes(kind) ?? false) || (value != null && value !== ''));
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="cbom-detail-row">
      <dt>{label}</dt>
      <dd>{children == null || children === '' ? '—' : children}</dd>
    </div>
  );
}

/** CBOM cryptographic asset page, the CBOM counterpart of the SBOM / AI BOM component detail. */
export function CbomComponentDetailPanel({ componentId, applicationName, onClose, backLabel = '← Back to BOM Components' }: {
  componentId: string; applicationName?: string | null; onClose: () => void; backLabel?: string;
}) {
  const query = useQuery({ queryKey: ['cbom-component-detail', componentId], queryFn: () => api.getCbomComponentDetail(componentId) });
  const location = useLocation();
  // Related components open their own page and return here.
  const currentPath = `${location.pathname}${location.search}`;
  const [tab, setTab] = React.useState<Tab>('overview');
  React.useEffect(() => { setTab('overview'); }, [componentId]);
  const d = query.data;
  const open = d ? d.findings.filter((f) => f.status === 'OPEN' && f.evidenceState !== 'WITHDRAWN') : [];
  const count = (severity: string) => open.filter((f) => f.severity === severity).length;
  const tabs: Array<{ key: Tab; label: string }> = [
    { key: 'overview', label: 'Overview' },
    { key: 'findings', label: `Findings (${d?.findings.length ?? 0})` },
    { key: 'evidence', label: `Evidence & claims (${d?.claims.length ?? 0})` },
    { key: 'relationships', label: `Relationships (${d?.relationships.length ?? 0})` },
  ];

  const content = (
    <div className="cbom-component-page">
      <div><button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>{backLabel}</button></div>
      <AsyncSection state={query.isPending ? 'pending' : query.isError && !d ? 'error' : 'ready'} loadingLabel="Loading cryptographic asset…"
        errorMessage="The cryptographic asset could not be loaded." onRetry={() => void query.refetch()} retryLabel="Retry cryptographic asset"
        retrying={query.isFetching}>
        {d && (
          <>
            <div className="panel cbom-component-header">
              <div>
                <div className="cbom-component-title">
                  <h2>{d.component.name}</h2>
                  {d.component.highestSeverity
                    ? <span className={`status-badge ${severityBadgeClass(d.component.highestSeverity)}`}>{d.component.highestSeverity}</span>
                    : <span className="status-pill status-auto_closed">No open findings</span>}
                </div>
                {d.properties.bomRef && <div className="mono panel-caption">{String(d.properties.bomRef)}</div>}
                <div className="cbom-component-tags">
                  <span className="tag">CBOM</span>
                  <span className="status-pill status-auto_closed">{titleCase(d.component.assetType)}</span>
                  {d.properties.active === false && <span className="status-pill status-failure">Inactive</span>}
                </div>
              </div>
              <div className="cbom-component-stats">
                <div className="panel"><strong>{open.length}</strong><span className="panel-caption">Open findings</span></div>
                <div className="panel"><strong>{count('CRITICAL')}</strong><span className="panel-caption">Critical</span></div>
                <div className="panel"><strong>{count('HIGH')}</strong><span className="panel-caption">High</span></div>
                <div className="panel"><strong>{d.component.riskScore == null ? '—' : d.component.riskScore.toFixed(2)}</strong><span className="panel-caption">Risk score / 10</span></div>
              </div>
            </div>

            <div className="cbom-component-tabs" role="tablist" aria-label="Cryptographic asset sections">
              {tabs.map((item) => (
                <button key={item.key} type="button" role="tab" id={`cbom-tab-${item.key}`} aria-selected={tab === item.key}
                  aria-controls="cbom-component-tabpanel" className={tab === item.key ? 'active' : undefined} onClick={() => setTab(item.key)}>
                  {item.label}
                </button>
              ))}
            </div>

            <div id="cbom-component-tabpanel" role="tabpanel" aria-labelledby={`cbom-tab-${tab}`}>
              {tab === 'overview' && (
                <div className="cbom-component-grid">
                  <section className="panel" aria-labelledby="cbom-details-heading">
                    <h4 id="cbom-details-heading">Details</h4>
                    <details>
                      <summary>How this risk score is calculated</summary>
                      <p>Highest current rule severity: Critical 9.5, High 7.5, Medium 5, Low 2.5, Info 0.5. Multiply by sensitivity, transmission and lifecycle factors, then cap at 10. Application criticality is not a multiplier.</p>
                      <p>Missing sensitivity, transmission or lifecycle values use a neutral multiplier of 1. Missing evidence remains unknown; this score does not establish complete coverage.</p>
                    </details>
                    <dl>
                      <Row label="Name">{d.component.name}</Row>
                      <Row label="bom-ref"><span className="mono cbom-wrap">{d.properties.bomRef as string}</span></Row>
                      <Row label="Asset type">{titleCase(d.component.assetType)}</Row>
                      <Row label="Component type">{d.properties.componentType as string}</Row>
                      <Row label="State">{d.properties.state as string}</Row>
                      <Row label="Description">{d.properties.description as string}</Row>
                      <Row label="Application">{d.component.assetName ?? applicationName}{d.component.environment ? ` (${d.component.environment})` : ''}</Row>
                      <Row label="Source document">{d.component.sourceDocument}</Row>
                      <Row label="BOM types"><span className="tag">CBOM</span></Row>
                      <Row label="Ingested">{d.properties.createdAt ? timeAgo(String(d.properties.createdAt)) : null}</Row>
                      <Row label="Last observed">{d.properties.updatedAt ? timeAgo(String(d.properties.updatedAt)) : null}</Row>
                      <Row label="Fingerprint"><span className="mono cbom-wrap">{d.properties.componentFingerprint as string}</span></Row>
                    </dl>
                  </section>
                  <section className="panel" aria-labelledby="cbom-crypto-heading">
                    <h4 id="cbom-crypto-heading">Cryptographic properties</h4>
                    <dl>
                      {visibleFields(d).map(({ field, value }) => (
                        <Row key={field.label} label={field.label}>{value == null ? null : String(value)}</Row>
                      ))}
                    </dl>
                  </section>
                </div>
              )}

              {tab === 'findings' && (d.findings.length === 0 ? <div className="empty-state"><p>No findings were raised for this cryptographic asset.</p></div> : (
                <div className="table-scroll">
                  <table className="data-table">
                    <thead><tr><th>Severity</th><th>Finding</th><th>Recommendation</th><th>Evidence</th><th>Status</th><th>Finding queue</th><th>Last seen</th></tr></thead>
                    <tbody>
                      {d.findings.map((finding) => (
                        <tr key={finding.id}>
                          <td><span className={`status-badge ${severityBadgeClass(finding.severity)}`}>{finding.severity}</span></td>
                          <td><strong>{finding.title}</strong><div className="panel-caption">{finding.ruleId}{finding.ruleVersion ? ` v${finding.ruleVersion}` : ''} · {titleCase(finding.riskClass)}</div>
                            {finding.detail && <div>{finding.detail}</div>}</td>
                          <td>{finding.recommendation ?? '—'}</td>
                          <td>{presenceLabel(finding.evidenceState)}</td>
                          <td>{titleCase(finding.status)}</td>
                          <td>{finding.canonical ? (
                            <><Link to={pathForFindingDetail(finding.canonical.id)}>{finding.canonical.displayId}</Link>
                              <div className="panel-caption">{titleCase(finding.canonical.status)}{finding.canonical.assigneeName ? ` · ${finding.canonical.assigneeName}` : ''}
                                {finding.canonical.dueAt ? ` · due ${formatDate(finding.canonical.dueAt)}` : ''}</div></>
                          ) : <span className="panel-caption">Not yet in the queue</span>}</td>
                          <td>{finding.lastSeenAt ? timeAgo(finding.lastSeenAt) : '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ))}

              {tab === 'evidence' && (
                <div className="cbom-component-grid">
                  <section className="panel" aria-labelledby="cbom-source-locations-heading">
                    <h4 id="cbom-source-locations-heading">Source locations</h4>
                    <SourceLocations value={d.properties.sourceLocations} />
                  </section>
                  <section className="panel" aria-labelledby="cbom-provenance-heading">
                    <h4 id="cbom-provenance-heading">Source provenance</h4>
                    {d.provenance ? (
                      <dl>
                        <Row label="Document">{d.provenance.documentName}</Row>
                        <Row label="Document status">{titleCase(d.provenance.bomStatus)}</Row>
                        <Row label="Serial number"><span className="mono cbom-wrap">{d.provenance.serialNumber}</span></Row>
                        <Row label="SHA-256"><span className="mono cbom-wrap">{d.provenance.checksumSha256}</span></Row>
                        <Row label="Source">{[d.provenance.sourceMethod, d.provenance.sourceType, d.provenance.sourceLabel].filter(Boolean).join(' · ')}</Row>
                        <Row label="Ingested">{formatDate(d.provenance.ingestedAt)}</Row>
                        <Row label="Rule package">{d.provenance.rulePackage ?? 'Not yet assessed'}</Row>
                        <Row label="Package digest"><span className="mono cbom-wrap">{d.provenance.rulePackageDigest}</span></Row>
                        <Row label="Evaluator">{d.provenance.evaluatorVersion}</Row>
                        <Row label="Assessed">{formatDate(d.provenance.assessedAt)}</Row>
                      </dl>
                    ) : <p className="panel-caption">The source document is no longer available.</p>}
                  </section>
                  <section className="panel" aria-labelledby="cbom-claims-heading">
                    <h4 id="cbom-claims-heading">Important claims</h4>
                    {d.claims.length === 0 ? <p className="panel-caption">No assessed claims yet. Run an assessment to record claim assurance.</p> : (
                      <ul className="cbom-claim-list">
                        {d.claims.map((claim) => (
                          <li key={claim.claimPath}>
                            <code>{claim.claimPath}</code>{' '}
                            <span className="tag">{assuranceLabel(claim.assuranceLevel)}</span>{' '}
                            <span className="tag">{presenceLabel(claim.evidenceState)}</span>
                            <div className="panel-caption">{claim.explanation}</div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </section>
                </div>
              )}

              {tab === 'relationships' && (
                <div className="cbom-component-grid">
                  <section className="panel" aria-labelledby="cbom-relationships-heading">
                    <h4 id="cbom-relationships-heading">Declared relationships</h4>
                    {d.relationships.length === 0 ? <p className="panel-caption">This asset declares no relationships.</p> : (
                      <div className="table-scroll">
                        <table className="data-table">
                          <thead><tr><th>Direction</th><th>Relationship</th><th>Related asset</th><th>Evidence</th></tr></thead>
                          <tbody>
                            {d.relationships.map((relationship) => (
                              <tr key={`${relationship.direction}-${relationship.relationshipType}-${relationship.otherId}`}>
                                <td>{relationship.direction === 'OUTBOUND' ? 'Outbound' : 'Inbound'}</td>
                                <td>{titleCase(relationship.relationshipType)}</td>
                                <td>
                                  {relationship.otherType === 'COMPONENT' ? (
                                    <Link to={pathForCbomComponent(relationship.otherId, currentPath)}>{relationship.otherName ?? relationship.otherId}</Link>
                                  ) : (relationship.otherName ?? relationship.otherId)}
                                  {' '}<span className="panel-caption">{relationship.otherType === 'ASSET' ? 'Application' : titleCase(relationship.otherType)}</span>
                                </td>
                                <td>{titleCase(relationship.evidenceKind)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </section>
                  <section className="panel" aria-labelledby="cbom-radius-heading">
                    <h4 id="cbom-radius-heading">Blast radius</h4>
                    <CbomBlastRadius componentId={d.component.id} returnTo={currentPath} />
                  </section>
                </div>
              )}
            </div>
          </>
        )}
      </AsyncSection>
    </div>
  );
  // The panel also opens inline from applications, outside the inventory route wrapper.
  return <div className="ui2-inventory-family">{content}</div>;
}
