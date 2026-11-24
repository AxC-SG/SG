import { SUPPRESSION_KIND_LABEL, hasExpiry, suppressionKind } from '../features/findings/suppressionKind';
import { CryptoTicketAttempts } from '../features/findings/CryptoTicketAttempts';
import { FindingCreateTicketAction } from '../features/findings/FindingCreateTicketAction';
import { FindingTicketDialog } from '../features/findings/FindingTicketDialog';
import { canCreateFindingTicket } from '../features/findings/ticketRouting';
import { OwnerChangedSinceTicketNote } from '../features/findings/OwnerChangedSinceTicketNote';
import { CryptoVerificationDialog, type CryptoVerificationMode } from '../features/findings/CryptoVerificationDialog';
import { ExceptionRequestDialog } from '../features/findings/ExceptionRequestDialog';
import { ExceptionSummaryPanel } from '../features/findings/ExceptionSummaryPanel';
import { isExceptionRequestRequired } from '../features/findings/exceptionPolicy';
import React from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import type { ExceptionType, Finding } from '../features/findings/types';
import { pathForCbomComponent, pathForVulnRepoView, pathForInventoryHostAsset, pathForInventoryViewWithSearch, type VulnerabilityIntelRouteView } from '../app/routes';
import { ApiError, apiRequest, api } from '../api/client';
import { AsyncSection } from '../components/AsyncSection';
import { Dialog } from '../components/Dialog';
import { usePageHeader } from '../app/pageHeaderState';
import { canRunSecurityWorkflow, hasRole } from '../features/auth/roles';
import { PageFreshnessStatus, latestFreshnessValue } from '../components/PageFreshnessStatus';
import { cveWorkbenchApi } from '../features/cve-workbench/api';
import type { AiSolutionApiResponse } from '../features/cve-workbench/api';
import type { CveDetail } from '../features/cve-workbench/types';
import type { HostAssetSummary } from '../features/inventory/api-types';
import { useRiskPolicyQuery } from '../features/cve-workbench/queries';
import { computeFindingPriorityScore, riskScoreLabel } from '../lib/riskScoring';
import { useActor } from '../features/auth/context';
import { findingOwnershipStatus } from '../features/ownership/resolvedOwnership';
import { ApplicationPrincipalPicker } from '../features/ownership/ApplicationPrincipalPicker';
import { FixContextPanel } from '../features/fix-intelligence/FixContextPanel';

// ─── helpers ──────────────────────────────────────────────────────────────────

function fmt(v?: string | null): string {
  if (!v) return '—';
  return v.replace(/[_-]+/g, ' ').toLowerCase().replace(/\b\w/g, c => c.toUpperCase());
}

function fmtDate(v?: string | null): string {
  if (!v) return '—';
  const d = new Date(v);
  return isNaN(d.getTime()) ? v : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

function fmtDt(v?: string | null): string {
  if (!v) return '—';
  const d = new Date(v);
  return isNaN(d.getTime()) ? v : d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function isOverdue(dueAt?: string | null): boolean {
  if (!dueAt) return false;
  return new Date(dueAt).getTime() < Date.now();
}

function statusCls(f: Finding): string {
  if (f.status === 'RESOLVED') return 'status-pill status-resolved';
  if (f.status === 'SUPPRESSED') return 'status-pill status-suppressed';
  if (f.status === 'AUTO_CLOSED') return 'status-pill status-auto-closed';
  if (f.status === 'OPEN' && f.decisionState === 'UNDER_INVESTIGATION') return 'status-pill status-investigating';
  return 'status-pill status-open';
}

function statusLabel(f: Finding): string {
  if (f.status === 'RESOLVED') return 'Resolved';
  if (f.status === 'AUTO_CLOSED') return 'Closed';
  if (f.status === 'SUPPRESSED') {
    return SUPPRESSION_KIND_LABEL[suppressionKind(f)];
  }
  if (f.status === 'OPEN' && f.decisionState === 'UNDER_INVESTIGATION') return 'Under Investigation';
  if (f.status === 'OPEN') return 'Open';
  return fmt(f.status);
}

// UUID pattern – finding IDs from the backend are always UUID format
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function updateWorkflow(findingId: string, payload: Record<string, unknown>) {
  if (!findingId || !UUID_RE.test(findingId)) {
    throw new Error(`Invalid finding ID "${findingId}" – navigate back to the Findings list and reopen this finding.`);
  }
  return apiRequest(`/findings/${findingId}/workflow`, { method: 'PUT', body: JSON.stringify(payload) });
}

// ─── sub-components ───────────────────────────────────────────────────────────

function KVRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="fd3-kv-row">
      <span className="fd3-kv-key">{label}</span>
      <span className="fd3-kv-val">{children ?? <span className="fd3-empty">—</span>}</span>
    </div>
  );
}

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="fd3-panel">
      <div className="fd3-panel-title">{title}</div>
      <div className="fd3-panel-body">{children}</div>
    </div>
  );
}

type FixDescriptionJson = {
  summary?: string;
  fix_type?: string;
  os_hint?: string | null;
  primary_fix?: {
    action?: string;
    target_version?: string | null;
    applies_to?: string | null;
    reboot_required?: boolean | null;
    verification?: string | null;
    patch_id?: string | null;
  } | null;
  compensating_controls?: Array<{ control?: string; effort?: string; effectiveness?: string }> | null;
  rollback_plan?: string[] | null;
  lifecycle_warning?: string | null;
};

function FixDescriptionDetail({ description }: { description: string }) {
  let parsed: FixDescriptionJson | null = null;
  try { parsed = JSON.parse(description) as FixDescriptionJson; } catch { /* fall through */ }

  if (!parsed || typeof parsed !== 'object') {
    return <p style={{ marginTop: 6, lineHeight: 1.6, whiteSpace: 'pre-wrap' }}>{description}</p>;
  }

  const WRAP: React.CSSProperties = { marginTop: 10, fontSize: 12, lineHeight: 1.6 };
  const SECTION: React.CSSProperties = { fontWeight: 700, fontSize: 10, letterSpacing: '0.07em', color: 'var(--dp-text-2)', textTransform: 'uppercase', marginTop: 12, marginBottom: 6 };
  // Two-column grid: label 110px, value fills rest — no wrapping in narrow columns
  const GRID: React.CSSProperties = { display: 'grid', gridTemplateColumns: '110px 1fr', gap: '3px 10px', marginBottom: 2 };
  const KEY: React.CSSProperties = { fontWeight: 600, color: 'var(--dp-text-2)', fontSize: 11, alignSelf: 'start', paddingTop: 1 };
  const VAL: React.CSSProperties = { color: 'var(--dp-text)', fontSize: 12, wordBreak: 'break-word' };

  return (
    <div style={WRAP}>
      {parsed.primary_fix && (
        <>
          <div style={SECTION}>Primary Fix</div>
          {parsed.primary_fix.action && <div style={GRID}><span style={KEY}>Action</span><span style={VAL}>{parsed.primary_fix.action}</span></div>}
          {parsed.primary_fix.applies_to && <div style={GRID}><span style={KEY}>Applies To</span><span style={VAL}>{parsed.primary_fix.applies_to}</span></div>}
          {parsed.primary_fix.target_version && <div style={GRID}><span style={KEY}>Target Version</span><span style={{ ...VAL, fontFamily: 'monospace', fontSize: 11 }}>{parsed.primary_fix.target_version}</span></div>}
          {parsed.primary_fix.reboot_required != null && <div style={GRID}><span style={KEY}>Reboot Required</span><span style={VAL}>{parsed.primary_fix.reboot_required ? 'Yes' : 'No'}</span></div>}
          {parsed.primary_fix.verification && <div style={GRID}><span style={KEY}>Verification</span><span style={VAL}>{parsed.primary_fix.verification}</span></div>}
        </>
      )}

      {parsed.compensating_controls && parsed.compensating_controls.length > 0 && (
        <>
          <div style={SECTION}>Compensating Controls</div>
          {parsed.compensating_controls.map((c, i) => (
            <div key={i} style={{ flexDirection: 'column', display: 'flex', marginBottom: 8, paddingLeft: 8, borderLeft: '2px solid var(--dp-border)' }}>
              <span style={{ fontWeight: 600, fontSize: 12 }}>{c.control}</span>
              {(c.effort || c.effectiveness) && (
                <span style={{ color: 'var(--dp-text-2)', fontSize: 11 }}>
                  {[c.effort && `Effort: ${c.effort}`, c.effectiveness && `Effectiveness: ${c.effectiveness}`].filter(Boolean).join(' · ')}
                </span>
              )}
            </div>
          ))}
        </>
      )}

      {parsed.rollback_plan && parsed.rollback_plan.length > 0 && (
        <>
          <div style={SECTION}>Rollback Plan</div>
          <ol style={{ margin: '4px 0 0', paddingLeft: 18 }}>
            {parsed.rollback_plan.map((step, i) => (
              <li key={i} style={{ fontSize: 12, lineHeight: 1.6, marginBottom: 2 }}>{step}</li>
            ))}
          </ol>
        </>
      )}

      {parsed.lifecycle_warning && (
        <>
          <div style={SECTION}>Lifecycle Warning</div>
          <p style={{ margin: '4px 0 0', fontSize: 12, lineHeight: 1.5, color: '#b7791f' }}>{parsed.lifecycle_warning}</p>
        </>
      )}

      {parsed.os_hint && (
        <>
          <div style={SECTION}>OS Hint</div>
          <p style={{ margin: '4px 0 0', fontSize: 12 }}>{parsed.os_hint}</p>
        </>
      )}
    </div>
  );
}

// ─── main component ───────────────────────────────────────────────────────────

type ActionType = 'defer' | 'resolve' | 'under-investigation' | 'false-positive' | 'accept-risk' | 'reopen';

/** A direct exception the tenant policy refused; the request flow carries its values over. */
type PolicyRequest = { type: ExceptionType; reason: string; expiry: string };

function isAccessOrMissing(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 403 || error.status === 404);
}

// findingRef is the route identifier. Router state still supplies the record when present; otherwise the
// record is looked up directly. The lookup accepts UUIDs today; display-ID lookup is owned by N01.
export function FindingDetailPage({ findingRef }: { findingRef?: string } = {}) {
  const actor = useActor();
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();

  const finding = (location.state as { finding?: Finding } | null)?.finding ?? null;
  const returnTo = searchParams.get('returnTo') || '/findings';
  const policyQuery = useRiskPolicyQuery();
  const lookupQuery = useQuery({
    queryKey: ['finding-detail', findingRef],
    queryFn: () => api.getFinding(findingRef!),
    enabled: !finding && !!findingRef,
    retry: (failureCount, error) => !isAccessOrMissing(error) && failureCount < 2,
  });

  // ── local state ────────────────────────────────────────────────────────────
  const [currentFinding, setCurrentFinding] = React.useState<Finding | null>(finding);
  const [assignedTo, setAssignedTo] = React.useState(finding?.assignedTo ?? '');
  const [editingAssignee, setEditingAssignee] = React.useState(false);
  const [assigneeSaving, setAssigneeSaving] = React.useState(false);
  const [principalError, setPrincipalError] = React.useState('');

  const [assignmentGroup, setAssignmentGroup] = React.useState(finding?.ownerGroup ?? '');
  const [editingGroup, setEditingGroup] = React.useState(false);
  const [groupSaving, setGroupSaving] = React.useState(false);

  const [actionModal, setActionModal] = React.useState<ActionType | null>(null);
  const [actionLoading, setActionLoading] = React.useState(false);
  const [actionError, setActionError] = React.useState('');
  const [actionDone, setActionDone] = React.useState('');

  // action form fields
  const canMutateFinding = canRunSecurityWorkflow(actor);
  // The shell owns the route H1; the record title replaces the fallback once the finding is known.
  usePageHeader(currentFinding ? { title: `Finding ${currentFinding.displayId || currentFinding.id}` } : null);

  const [deferReason, setDeferReason] = React.useState('');
  const [deferExpiry, setDeferExpiry] = React.useState('');
  const [compensatingControl, setCompensatingControl] = React.useState('');
  const [suppressionMode, setSuppressionMode] = React.useState<'REQUEST' | 'DIRECT'>('REQUEST');
  const [decisionLoadingId, setDecisionLoadingId] = React.useState<string | null>(null);
  const [decisionError, setDecisionError] = React.useState('');
  const [verificationMode, setVerificationMode] = React.useState<CryptoVerificationMode | null>(null);
  const [verificationMessage, setVerificationMessage] = React.useState<{ tone: 'success' | 'error'; text: string } | null>(null);
  const [fpJustification, setFpJustification] = React.useState('');
  const [riskJustification, setRiskJustification] = React.useState('');
  const [policyRequest, setPolicyRequest] = React.useState<PolicyRequest | null>(null);
  const [exceptionState, setExceptionState] = React.useState<string | undefined>();
  const queryClient = useQueryClient();
  const [ticketDialogOpen, setTicketDialogOpen] = React.useState(false);

  const [activeTab, setActiveTab] = React.useState<'overview' | 'affected-assets'>('overview');

  // remote data
  const [cveDetail, setCveDetail] = React.useState<CveDetail | null>(null);
  const [aiSolution, setAiSolution] = React.useState<AiSolutionApiResponse | null>(null);
  const [hostAssetId, setHostAssetId] = React.useState<string | null>(null);
  const [hostAsset, setHostAsset] = React.useState<HostAssetSummary | null>(null);
  const [loadingCveDetail, setLoadingCveDetail] = React.useState(false);
  const [loadingAiSolution, setLoadingAiSolution] = React.useState(false);
  const [loadingHostContext, setLoadingHostContext] = React.useState(false);

  const lookedUpFinding = lookupQuery.data;
  React.useEffect(() => {
    if (!lookedUpFinding) return;
    setCurrentFinding((current) => current ?? lookedUpFinding);
    setAssignedTo((current) => current || (lookedUpFinding.assignedTo ?? ''));
    setAssignmentGroup((current) => current || (lookedUpFinding.ownerGroup ?? ''));
  }, [lookedUpFinding]);

  const isCryptoFinding = currentFinding?.findingKind === 'CRYPTO';
  // A CRYPTO finding's affected asset is the CBOM cryptographic component named in its evidence.
  const cbomComponentId = React.useMemo(() => {
    if (!isCryptoFinding || !currentFinding?.evidence) return null;
    try {
      const value = (JSON.parse(currentFinding.evidence) as { cbomComponentId?: unknown }).cbomComponentId;
      return typeof value === 'string' && value.length > 0 ? value : null;
    } catch {
      return null;
    }
  }, [isCryptoFinding, currentFinding?.evidence]);
  const isTenantAdmin = hasRole(actor, 'TENANT_ADMIN');
  const isCriticalCryptoFinding = isCryptoFinding && ['CRITICAL', 'UNKNOWN'].includes((currentFinding?.severity ?? 'UNKNOWN').toUpperCase());
  const suppressionRequestsQuery = useQuery({
    queryKey: ['finding-suppression-requests', currentFinding?.id],
    queryFn: async () => (await api.listFindingSuppressionRequests())
      .filter(request => request.findingId === currentFinding?.id),
    // Crypto always lists its requests; any other kind does once a request exists or the policy asked for one.
    enabled: Boolean((isCryptoFinding || exceptionState === 'REQUESTED' || policyRequest) && currentFinding?.id && canMutateFinding),
  });
  // A crypto finding's vulnerabilityId is a CBOM rule id, so it must not drive CVE lookups.
  const findingVulnId = isCryptoFinding ? undefined : currentFinding?.vulnerabilityId;
  const findingAssetIdentifier = currentFinding?.assetIdentifier;
  const findingAssetName = currentFinding?.assetName;

  async function onVerificationCompleted(message: string) {
    if (!currentFinding) return;
    setVerificationMode(null);
    try {
      setCurrentFinding(await api.getFinding(currentFinding.id));
      setVerificationMessage({ tone: 'success', text: message });
    } catch (error) {
      setVerificationMessage({ tone: 'error', text: `${message} The finding could not be reloaded: ${error instanceof Error ? error.message : 'unknown error'}` });
    }
  }

  React.useEffect(() => {
    if (!findingVulnId) return;
    setLoadingCveDetail(true);
    setLoadingAiSolution(true);
    cveWorkbenchApi.getCveDetail(findingVulnId)
      .then(d => setCveDetail(d))
      .catch(() => setCveDetail(null))
      .finally(() => setLoadingCveDetail(false));
    cveWorkbenchApi.getSavedAiSolution(findingVulnId)
      .then(r => setAiSolution(r))
      .catch(() => setAiSolution(null))
      .finally(() => setLoadingAiSolution(false));
  }, [findingVulnId]);

  React.useEffect(() => {
    if (!findingAssetIdentifier) return;
    setLoadingHostContext(true);
    setHostAssetId(null);
    setHostAsset(null);
    api.listAssets().then(async (assets) => {
      const match = assets.find(
        a => a.identifier === findingAssetIdentifier || a.name === findingAssetName
      );
      if (match) {
        setHostAssetId(match.id);
        try {
          const detail = await api.getHostAssetDetail(match.id);
          setHostAsset(detail.host);
        } catch {
          setHostAsset(null);
        }
      }
    }).catch(() => {
      setHostAsset(null);
    }).finally(() => {
      setLoadingHostContext(false);
    });
  }, [findingAssetIdentifier, findingAssetName]);

  if (!currentFinding) {
    const lookupError = lookupQuery.error;
    const status = lookupError instanceof ApiError ? lookupError.status : null;
    const heading = !findingRef ? 'Finding not available'
      : lookupQuery.isPending || lookedUpFinding ? 'Loading finding'
      : status === 404 ? 'Finding not found'
      : status === 403 ? 'Finding not accessible'
      : 'Finding could not be loaded';
    return (
      <div className="page-grid ui2-experience-family">
        <section className="panel">
          <div style={{ padding: 48, textAlign: 'center' }}>
            <h2 style={{ marginBottom: 12 }}>{heading}</h2>
            {!findingRef ? (
              <p style={{ color: 'var(--dp-text-2)', marginBottom: 16 }}>
                Navigate here from the Findings list or the CVE Assessment Workbench.
              </p>
            ) : (
              <div style={{ marginBottom: 16 }}>
                <AsyncSection
                  state={lookupQuery.isPending || lookedUpFinding ? 'pending' : isAccessOrMissing(lookupError) ? 'unavailable' : 'error'}
                  loadingLabel={`Loading ${findingRef}…`}
                  unavailableMessage={status === 403
                    ? 'You do not have access to this finding in the current workspace.'
                    : `No finding matches ${findingRef}. Links that use a display ID can currently be opened only from the Findings list or the CVE Assessment Workbench.`}
                  errorMessage="The finding could not be loaded."
                  onRetry={() => void lookupQuery.refetch()}
                  retryLabel="Retry finding"
                  retrying={lookupQuery.isFetching}
                />
              </div>
            )}
            <button className="btn btn-secondary" onClick={() => navigate(returnTo)}>← Back to Findings</button>
          </div>
        </section>
      </div>
    );
  }

  const overdue = isOverdue(currentFinding.dueAt) && currentFinding.status === 'OPEN';

  // ── assignee save ──────────────────────────────────────────────────────────
  async function saveAssignee() {
    setAssigneeSaving(true);
    try {
      await updateWorkflow(currentFinding!.id, { assignedTo: assignedTo.trim() || null, actor: actor?.principal });
      setCurrentFinding(f => f ? { ...f, assignedTo: assignedTo.trim() || undefined } : f);
      setEditingAssignee(false);
    } catch { /**/ }
    finally { setAssigneeSaving(false); }
  }

  /** Release 3 F8: a canonical finding is assigned to an application principal, never to free text. */
  async function saveAssigneePrincipal(principalId: string | null) {
    if (!principalId) return;
    setPrincipalError('');
    try {
      await updateWorkflow(currentFinding!.id, { assigneePrincipalId: principalId, actor: actor?.principal });
      setCurrentFinding(f => f ? { ...f, assigneePrincipalId: principalId } : f);
    } catch (error) {
      setPrincipalError(error instanceof Error ? error.message : 'The assignee could not be saved.');
    }
  }

  async function saveAssignmentGroup() {
    setGroupSaving(true);
    try {
      await updateWorkflow(currentFinding!.id, { ownerGroup: assignmentGroup.trim() || null, actor: actor?.principal });
      setCurrentFinding(f => f ? { ...f, ownerGroup: assignmentGroup.trim() || undefined } : f);
      setEditingGroup(false);
    } catch { /**/ }
    finally { setGroupSaving(false); }
  }

  // ── modal helpers ──────────────────────────────────────────────────────────
  function openModal(t: ActionType) {
    setActionModal(t); setActionError(''); setActionDone('');
  }
  function openCryptoSuppression(mode: 'REQUEST' | 'DIRECT') {
    setSuppressionMode(mode);
    openModal('defer');
  }
  function closeModal() {
    setActionModal(null); setActionError(''); setActionDone('');
    setDeferReason(''); setDeferExpiry(''); setCompensatingControl(''); setFpJustification(''); setRiskJustification('');
  }
  async function applyWorkflow(payload: Record<string, unknown>, successMsg: string) {
    setActionLoading(true); setActionError('');
    try {
      await updateWorkflow(currentFinding!.id, payload);
      setCurrentFinding(f => {
        if (!f) return f;
        const updates: Partial<Finding> = {};
        if (payload.status) updates.status = payload.status as Finding['status'];
        if (payload.decisionState) updates.decisionState = payload.decisionState as Finding['decisionState'];
        if (payload.suppressionReason) updates.suppressionReason = payload.suppressionReason as string;
        if (payload.status === 'SUPPRESSED' && payload.suppressedUntil == null) updates.suppressedUntil = undefined;
        if (payload.suppressedUntil) updates.suppressedUntil = payload.suppressedUntil as string;
        if (payload.status === 'SUPPRESSED') updates.exceptionType = (payload.exceptionType as Finding['exceptionType']) ?? 'DEFERRED';
        if (payload.status === 'OPEN') {
          updates.exceptionType = undefined;
          updates.suppressedByRuleId = undefined;
          updates.suppressedByRuleName = undefined;
          updates.suppressionReason = undefined;
          updates.suppressedUntil = undefined;
        }
        return { ...f, ...updates };
      });
      setActionDone(successMsg);
    } catch (e) {
      if (payload.status === 'SUPPRESSED' && isExceptionRequestRequired(e)) {
        // Tenant policy allows this exception only through an approved request: hand the values to the request flow.
        setPolicyRequest({
          type: (payload.exceptionType as ExceptionType | undefined) ?? 'DEFERRED',
          reason: String(payload.suppressionReason ?? ''),
          expiry: typeof payload.suppressedUntil === 'string' ? payload.suppressedUntil.slice(0, 10) : '',
        });
        closeModal();
      } else {
        setActionError(String(e));
      }
    }
    finally { setActionLoading(false); }
  }

  async function handleResolve() {
    await applyWorkflow({ status: 'RESOLVED', actor: actor?.principal }, 'Finding marked as Resolved.');
  }
  async function handleDefer() {
    if (isCryptoFinding) {
      setActionLoading(true); setActionError('');
      try {
        const payload = {
          reason: deferReason,
          compensatingControl,
          proposedSuppressedUntil: new Date(deferExpiry).toISOString(),
        };
        if (suppressionMode === 'DIRECT') {
          await api.suppressFindingDirectly(currentFinding!.id, payload);
          setCurrentFinding(await api.getFinding(currentFinding!.id));
        } else {
          await api.requestFindingSuppression(currentFinding!.id, payload);
        }
        await suppressionRequestsQuery.refetch();
        setActionDone(suppressionMode === 'DIRECT'
          ? 'Finding suppressed under the tenant policy.'
          : 'Suppression request submitted for tenant-admin review.');
      } catch (e) { setActionError(String(e)); }
      finally { setActionLoading(false); }
      return;
    }
    await applyWorkflow({
      status: 'SUPPRESSED',
      exceptionType: 'DEFERRED',
      suppressionReason: deferReason || 'DEFERRED',
      suppressedUntil: new Date(deferExpiry).toISOString(),
      actor: actor?.principal,
    }, 'Finding deferred successfully.');
  }
  async function decideSuppression(requestId: string, decision: 'APPROVE' | 'REJECT') {
    setDecisionLoadingId(requestId); setDecisionError('');
    try {
      await api.decideFindingSuppression(requestId, { decision });
      await suppressionRequestsQuery.refetch();
      if (decision === 'APPROVE') {
        setCurrentFinding(await api.getFinding(currentFinding!.id));
      }
    } catch (e) { setDecisionError(String(e)); }
    finally { setDecisionLoadingId(null); }
  }
  async function handleFalsePositive() {
    await applyWorkflow({
      status: 'SUPPRESSED',
      exceptionType: 'FALSE_POSITIVE',
      suppressionReason: fpJustification.trim(),
      actor: actor?.principal,
    }, 'Finding marked as False Positive.');
  }
  async function handleAcceptRisk() {
    await applyWorkflow({
      status: 'SUPPRESSED',
      exceptionType: 'ACCEPTED_RISK',
      suppressionReason: riskJustification.trim(),
      suppressedUntil: new Date(deferExpiry).toISOString(),
      compensatingControl: compensatingControl.trim(),
      actor: actor?.principal,
    }, 'Risk accepted.');
  }
  async function handleUnderInvestigation() {
    await applyWorkflow({ status: 'OPEN', decisionState: 'UNDER_INVESTIGATION', actor: actor?.principal }, 'Status updated to Under Investigation.');
  }
  async function handleReopen() {
    await applyWorkflow({ status: 'OPEN', actor: actor?.principal }, 'Finding re-opened successfully.');
  }
  // ── modal render ───────────────────────────────────────────────────────────
  function renderModal() {
    if (!actionModal) return null;
    const TITLES: Record<ActionType, string> = {
      'defer': isCryptoFinding
        ? (suppressionMode === 'DIRECT' ? 'Suppress Cryptographic Finding' : 'Request Cryptographic Suppression')
        : 'Defer Finding',
      'resolve': 'Resolve Finding',
      'under-investigation': 'Mark Under Investigation',
      'false-positive': 'Mark as False Positive',
      'accept-risk': 'Accept Risk',
      'reopen': 'Re-open Finding',
    };
    return (
      <Dialog isOpen labelledBy="fd3-action-title" onClose={closeModal} busy={actionLoading}
        busyMessage="Updating the finding… this dialog can be closed when the request finishes." className="fd3-modal">
          <div className="fd3-modal-header">
            <span id="fd3-action-title">{TITLES[actionModal]}</span>
            <button type="button" className="fd3-modal-close" aria-label="Close" onClick={closeModal} disabled={actionLoading}>✕</button>
          </div>
          <div className="fd3-modal-body">
            {actionError && <div className="notice error" role="alert" style={{ marginBottom: 12 }}>{actionError}</div>}
            {actionDone && <div className="notice success" role="status" style={{ marginBottom: 12 }}>{actionDone}</div>}

            {actionModal === 'defer' && !actionDone && (
              <div className="fd3-form">
                <p className="fd3-form-desc">
                  {isCryptoFinding
                    ? (suppressionMode === 'DIRECT'
                        ? 'Apply a time-bounded exception under the tenant policy. Critical and unknown-severity findings cannot use direct suppression.'
                        : 'Request a time-bounded exception. A tenant administrator must review it; critical findings also require a different approver and cannot be suppressed in a single-admin tenant.')
                    : 'Suppress this finding until a specified date.'}
                </p>
                <div className="fd3-form-row">
                  <label htmlFor="fd3-defer-reason">Reason</label>
                  <select id="fd3-defer-reason" value={deferReason} onChange={e => setDeferReason(e.target.value)} className="fd3-form-select">
                    <option value="">Select reason…</option>
                    <option value="RISK_ACCEPTED">Risk Accepted</option>
                    <option value="COMPENSATING_CONTROL">Compensating Control</option>
                    <option value="PENDING_PATCH">Pending Patch</option>
                    <option value="DEFERRED">Deferred</option>
                  </select>
                </div>
                {isCryptoFinding && (
                  <div className="fd3-form-row">
                    <label htmlFor="fd3-compensating-control">Compensating control</label>
                    <textarea id="fd3-compensating-control" className="fd3-form-textarea" rows={3}
                      value={compensatingControl} onChange={e => setCompensatingControl(e.target.value)}
                      placeholder="Describe the control that reduces risk during this exception period." />
                  </div>
                )}
                <div className="fd3-form-row">
                  <label htmlFor="fd3-defer-expiry">Expires</label>
                  <input id="fd3-defer-expiry" type="date" className="fd3-form-input" value={deferExpiry} onChange={e => setDeferExpiry(e.target.value)} />
                </div>
              </div>
            )}

            {actionModal === 'resolve' && !actionDone && (
              <p className="fd3-form-desc">Mark this finding as resolved. This indicates the vulnerability has been remediated.</p>
            )}

            {actionModal === 'under-investigation' && !actionDone && (
              <p className="fd3-form-desc">Mark the decision state as <strong>Under Investigation</strong>. The finding will remain open while being actively reviewed.</p>
            )}

            {actionModal === 'false-positive' && !actionDone && (
              <div className="fd3-form">
                <p className="fd3-form-desc">Mark this finding as a false positive and suppress it.</p>
                <div className="fd3-form-row">
                  <label htmlFor="fd3-fp-justification">Justification</label>
                  <textarea id="fd3-fp-justification" className="fd3-form-textarea" rows={3} value={fpJustification} onChange={e => setFpJustification(e.target.value)} placeholder="Why is this a false positive?" />
                </div>
              </div>
            )}

            {actionModal === 'accept-risk' && !actionDone && (
              <div className="fd3-form">
                <p className="fd3-form-desc">Accept the risk of this finding until an expiry date. An accepted risk needs a justification and a compensating control, and reopens when it expires.</p>
                <div className="fd3-form-row">
                  <label htmlFor="fd3-accept-justification">Justification</label>
                  <textarea id="fd3-accept-justification" className="fd3-form-textarea" rows={3} value={riskJustification}
                    onChange={e => setRiskJustification(e.target.value)} placeholder="Why is this risk acceptable?" />
                </div>
                <div className="fd3-form-row">
                  <label htmlFor="fd3-accept-control">Compensating control</label>
                  <textarea id="fd3-accept-control" className="fd3-form-textarea" rows={3} value={compensatingControl}
                    onChange={e => setCompensatingControl(e.target.value)}
                    placeholder="Describe the control that reduces risk during this exception period." />
                </div>
                <div className="fd3-form-row">
                  <label htmlFor="fd3-accept-expiry">Expires</label>
                  <input id="fd3-accept-expiry" type="date" className="fd3-form-input" value={deferExpiry} onChange={e => setDeferExpiry(e.target.value)} />
                </div>
              </div>
            )}

            {actionModal === 'reopen' && !actionDone && (
              <p className="fd3-form-desc">Re-open this finding and set its status back to <strong>Open</strong>. Any previous deferral or suppression will be cleared.</p>
            )}
          </div>
          <div className="fd3-modal-footer">
            {actionDone
              ? <button type="button" className="btn btn-secondary" onClick={closeModal}>Close</button>
              : <>
                  <button type="button" className="btn btn-secondary" onClick={closeModal} disabled={actionLoading}>Cancel</button>
                  <button type="button" className="btn btn-primary"
                    disabled={actionLoading || (actionModal === 'defer' && !deferExpiry) || (actionModal === 'defer' && isCryptoFinding && (!deferReason || !compensatingControl.trim()))
                      || (actionModal === 'false-positive' && !fpJustification.trim())
                      || (actionModal === 'accept-risk' && (!riskJustification.trim() || !deferExpiry || !compensatingControl.trim()))}
                    onClick={() => {
                      if (actionModal === 'defer') void handleDefer();
                      else if (actionModal === 'resolve') void handleResolve();
                      else if (actionModal === 'under-investigation') void handleUnderInvestigation();
                      else if (actionModal === 'false-positive') void handleFalsePositive();
                      else if (actionModal === 'accept-risk') void handleAcceptRisk();
                      else if (actionModal === 'reopen') void handleReopen();
                    }}>
                    {actionLoading ? 'Working…'
                      : actionModal === 'defer' ? (isCryptoFinding ? (suppressionMode === 'DIRECT' ? 'Suppress' : 'Submit Request') : 'Defer')
                      : actionModal === 'resolve' ? 'Resolve'
                      : actionModal === 'under-investigation' ? 'Set Under Investigation'
                      : actionModal === 'reopen' ? 'Re-open'
                      : actionModal === 'accept-risk' ? 'Accept Risk'
                      : 'Mark False Positive'}
                  </button>
                </>
            }
          </div>
      </Dialog>
    );
  }

  // ─── render ────────────────────────────────────────────────────────────────

  const cve = currentFinding.vulnerabilityId;
  const ownership = currentFinding.ownership;
  const ownershipSource = ownership?.sourceSystem || ownership?.sourceType || '—';
  // Release 3 F8: decided per finding from the envelope's authority state.
  const canonicalOwnership = ownership?.authorityState === 'CANONICAL';

  // Parse grouped-finding evidence
  const evidencePayload = (() => {
    try { return JSON.parse(currentFinding.evidence ?? '{}') as Record<string, unknown>; }
    catch { return {} as Record<string, unknown>; }
  })();
  const isGroupedFinding = Boolean(evidencePayload.groupedFinding);
  const affectedAssetsFromEvidence = (Array.isArray(evidencePayload.affectedAssets)
    ? evidencePayload.affectedAssets
    : []) as Array<{ componentId?: string; assetId?: string; assetIdentifier?: string; assetName?: string; packageName?: string; version?: string; assetType?: string; businessCriticality?: string; environment?: string }>;
  const affectedAssetCount = isGroupedFinding && affectedAssetsFromEvidence.length > 0
    ? affectedAssetsFromEvidence.length : 1;

  // Most relevant fix record for this finding
  const relevantFix = (cveDetail?.fixes ?? []).find(f =>
    f.softwareEntities?.some(e => e.name?.toLowerCase() === currentFinding.packageName?.toLowerCase())
  ) ?? cveDetail?.fixes?.[0] ?? null;
  const latestDataUpdate = latestFreshnessValue([
    currentFinding.updatedAt,
    currentFinding.lastObservedAt,
    currentFinding.firstObservedAt,
    cveDetail?.summary.modifiedAt,
    cveDetail?.summary.publishedAt,
    aiSolution?.generatedAt,
    hostAsset?.lastInventoryAt,
    hostAsset?.lastCmdbSyncAt,
    hostAsset?.ssmLastPingAt,
  ]);
  const loadingSupportingContext = loadingCveDetail || loadingAiSolution || loadingHostContext;

  return (
    <div className="fd3-page">

      {/* ── top bar ─────────────────────────────────────────────────────── */}
      <div className="fd3-topbar">
        <button type="button" className="fd3-back-btn" onClick={() => navigate(returnTo)}>← Back to Findings</button>
        <span className="fd3-finding-id mono">{currentFinding.displayId || currentFinding.id}</span>
        <span className={statusCls(currentFinding)}>{statusLabel(currentFinding)}</span>
        {overdue && <span className="fd3-target-missed">⚠ Target Missed</span>}
        <div style={{ flex: 1 }} />
        {!canMutateFinding ? (
          <span className="fd3-readonly-note" role="note">Read-only access: workflow actions are not available.</span>
        ) : (
        <div className="fd3-actions" role="group" aria-label="Finding actions">
          {canCreateFindingTicket(actor, currentFinding.status, currentFinding.incidentId) && (
            <button type="button" className="fd3-action-btn fd3-action-btn--incident" onClick={() => setTicketDialogOpen(true)}>+ Create Incident</button>
          )}
          {currentFinding.status === 'OPEN' && (
            <>
              <button type="button" className="fd3-action-btn" onClick={() => openModal('under-investigation')}>Under Investigation</button>
              <button type="button" className="fd3-action-btn" onClick={() => isCryptoFinding ? openCryptoSuppression('REQUEST') : openModal('defer')}>{isCryptoFinding ? 'Request Suppression' : 'Defer'}</button>
              {isCryptoFinding && isTenantAdmin && !isCriticalCryptoFinding && (
                <button type="button" className="fd3-action-btn" onClick={() => openCryptoSuppression('DIRECT')}>Suppress Directly</button>
              )}
              {isCryptoFinding && currentFinding.verificationStatus !== 'REQUESTED' && (
                <button type="button" className="fd3-action-btn" onClick={() => setVerificationMode('REQUEST')}>Request Verification</button>
              )}
              {isCryptoFinding && currentFinding.verificationStatus === 'REQUESTED' && (
                <>
                  <button type="button" className="fd3-action-btn" onClick={() => setVerificationMode('ACCEPT')}>Accept Verification</button>
                  <button type="button" className="fd3-action-btn" onClick={() => setVerificationMode('REJECT')}>Reject Verification</button>
                </>
              )}
              <button type="button" className="fd3-action-btn" onClick={() => openModal('resolve')}>Resolve</button>
              {!isCryptoFinding && <button type="button" className="fd3-action-btn fd3-action-btn--fp" onClick={() => openModal('false-positive')}>False Positive</button>}
              <button type="button" className="fd3-action-btn" onClick={() => isCryptoFinding
                ? setPolicyRequest({ type: 'ACCEPTED_RISK', reason: '', expiry: '' })
                : openModal('accept-risk')}>Accept Risk</button>
            </>
          )}
          {currentFinding.status !== 'OPEN' && (
            <button type="button" className="fd3-action-btn fd3-action-btn--reopen" onClick={() => openModal('reopen')}>Re-open</button>
          )}
        </div>
        )}
      </div>

      {policyRequest && (
        <ExceptionRequestDialog
          findingId={currentFinding.id}
          type={policyRequest.type}
          initialReason={policyRequest.reason}
          initialExpiry={policyRequest.expiry}
          onClose={() => setPolicyRequest(null)}
          onSubmitted={() => {
            void queryClient.invalidateQueries({ queryKey: ['finding-exception', currentFinding.id] });
            void suppressionRequestsQuery.refetch();
          }}
        />
      )}

      <FindingTicketDialog findingId={currentFinding.id} isOpen={ticketDialogOpen} onClose={() => setTicketDialogOpen(false)}
        onCreated={() => void api.getFinding(currentFinding.id).then(setCurrentFinding)} />

      <FindingCreateTicketAction
        findingId={currentFinding.id}
        status={currentFinding.status}
        incidentId={currentFinding.incidentId}
        onCreated={() => void api.getFinding(currentFinding.id).then(setCurrentFinding)}
      />

      {currentFinding.incidentId && <OwnerChangedSinceTicketNote findingId={currentFinding.id} ownership={currentFinding.ownership} />}

      {isCryptoFinding && (
        <>
          {verificationMessage && (
            <div className={`notice ${verificationMessage.tone}`} role={verificationMessage.tone === 'error' ? 'alert' : 'status'}>{verificationMessage.text}</div>
          )}
          <CryptoVerificationDialog findingId={currentFinding.id} mode={verificationMode} targetState={currentFinding.targetState}
            onClose={() => setVerificationMode(null)} onCompleted={(message) => void onVerificationCompleted(message)} />
          <CryptoTicketAttempts findingId={currentFinding.id} ticketed={Boolean(currentFinding.incidentId)} canRetry={canMutateFinding}
            onTicketed={() => void api.getFinding(currentFinding.id).then(setCurrentFinding)} />
        </>
      )}

      <PageFreshnessStatus
        updatedAt={latestDataUpdate}
        isRefreshing={loadingSupportingContext}
        refreshLabel="Loading supporting investigation context while keeping the finding visible…"
      />

      <div style={{ marginBottom: 16 }}>
        <ExceptionSummaryPanel
          findingId={currentFinding.id}
          finding={currentFinding}
          canViewDetail={canMutateFinding}
          currentOwner={currentFinding.ownership
            ? { label: currentFinding.ownership.displayName, status: currentFinding.ownership.authorityState === 'CANONICAL' ? currentFinding.ownership.ownershipStatus : null }
            : null}
          target={isCryptoFinding ? <span className="mono">{currentFinding.assetName || currentFinding.packageName}</span> : undefined}
          onStateChange={setExceptionState}
        />
      </div>

      {(isCryptoFinding || exceptionState === 'REQUESTED' || policyRequest) && canMutateFinding && (
        <div className="fd3-panel" style={{ marginBottom: 16 }}>
          <div className="fd3-panel-title">Suppression governance</div>
          <div className="fd3-panel-body">
            {decisionError && <div className="notice error" role="alert" style={{ marginBottom: 10 }}>{decisionError}</div>}
            {suppressionRequestsQuery.isPending ? (
              <p className="fd3-muted">Loading suppression requests…</p>
            ) : suppressionRequestsQuery.isError ? (
              <div className="notice error" role="alert">Suppression request history could not be loaded.</div>
            ) : suppressionRequestsQuery.data?.length ? (
              <div style={{ display: 'grid', gap: 10 }}>
                {suppressionRequestsQuery.data.map(request => (
                  <div key={request.id} style={{ border: '1px solid var(--dp-border)', borderRadius: 8, padding: 12 }}>
                    <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                      <strong>{fmt(request.status)}</strong>
                      <span>{fmt(request.severityAtRequest)}</span>
                      <span className="fd3-muted">Requested {fmtDt(request.requestedAt)} by {request.requestedBy}</span>
                      <span className="fd3-muted">Decision due {fmtDt(request.decisionDueAt)}</span>
                    </div>
                    <p style={{ margin: '8px 0 4px' }}><strong>Reason:</strong> {fmt(request.reason)}</p>
                    <p style={{ margin: 0 }}><strong>Compensating control:</strong> {request.compensatingControl}</p>
                    <p className="fd3-muted" style={{ margin: '4px 0 0' }}>Requested expiry: {fmtDt(request.proposedSuppressedUntil)}</p>
                    {request.decisionReason && <p style={{ margin: '4px 0 0' }}><strong>Decision:</strong> {request.decisionReason}</p>}
                    {isTenantAdmin && (request.status === 'REQUESTED' || request.status === 'PENDING') && (
                      <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                        <button type="button" className="btn btn-primary" disabled={decisionLoadingId === request.id}
                          onClick={() => void decideSuppression(request.id, 'APPROVE')}>Approve</button>
                        <button type="button" className="btn btn-secondary" disabled={decisionLoadingId === request.id}
                          onClick={() => void decideSuppression(request.id, 'REJECT')}>Reject</button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <p className="fd3-muted" style={{ margin: 0 }}>{isCryptoFinding ? 'No suppression requests exist for this cryptographic finding.' : 'No suppression requests exist for this finding.'}</p>
            )}
          </div>
        </div>
      )}

      {/* ── tab bar ─────────────────────────────────────────────────────── */}
      <div className="fd3-tab-bar">
        <button
          className={`fd3-tab${activeTab === 'overview' ? ' fd3-tab--active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >Overview</button>
        <button
          className={`fd3-tab${activeTab === 'affected-assets' ? ' fd3-tab--active' : ''}`}
          onClick={() => setActiveTab('affected-assets')}
        >
          Affected Assets
          <span className="fd3-tab-count">{affectedAssetCount}</span>
        </button>
      </div>

      {/* ── OVERVIEW TAB ────────────────────────────────────────────────── */}
      {activeTab === 'overview' && (
        <div className="fd3-body">

          {/* ── LEFT ──────────────────────────────────────────────────── */}
          <div className="fd3-col fd3-col-left">

            {/* 1. Details (at top-left) */}
            <Panel title="Details">
              <div className="fd3-kv-table">
                <KVRow label="Status">
                  <span className={statusCls(currentFinding)}>{statusLabel(currentFinding)}</span>
                </KVRow>
                <KVRow label="Created By">
                  {currentFinding.creationSource === 'MANUAL' ? 'Manual' : 'Automatic'}
                </KVRow>
                {(() => {
                  const p = computeFindingPriorityScore(currentFinding, policyQuery.data);
                  const cls = `risk-score-badge risk-score-badge--${riskScoreLabel(p.score).toLowerCase()}`;
                  return (
                    <KVRow label="S.AI Priority">
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                        <span className={cls}>{p.score.toFixed(1)}</span>
                        {p.topReasons.length > 0 && (
                          <span className="fd3-muted" style={{ fontSize: 11 }}>
                            {p.topReasons.join(' · ')}
                          </span>
                        )}
                      </span>
                    </KVRow>
                  );
                })()}
                <KVRow label="Due Date">
                  {currentFinding.dueAt
                    ? <span className={overdue ? 'fd3-overdue' : undefined}>{fmtDate(currentFinding.dueAt)}{overdue && ' ⚠'}</span>
                    : <span className="fd3-muted">—</span>}
                </KVRow>
                {currentFinding.status === 'SUPPRESSED' && !currentFinding.suppressedByRuleId && hasExpiry(suppressionKind(currentFinding)) && (
                  <KVRow label={suppressionKind(currentFinding) === 'ACCEPTED_RISK' ? 'Risk Acceptance Expiry' : 'Deferral Date'}>{fmtDate(currentFinding.suppressedUntil)}</KVRow>
                )}
                {currentFinding.suppressedByRuleName && (
                  <KVRow label="Suppression Rule">
                    <span style={{ fontWeight: 600 }}>{currentFinding.suppressedByRuleName}</span>
                  </KVRow>
                )}
                {currentFinding.suppressedByRuleName && currentFinding.suppressionReason && (
                  <KVRow label="Suppression Reason">{currentFinding.suppressionReason}</KVRow>
                )}
                {canonicalOwnership ? (
                  <KVRow label="Assignee">
                    <ApplicationPrincipalPicker label="Assignee" value={currentFinding.assigneePrincipalId ?? null}
                      onChange={(id) => void saveAssigneePrincipal(id)} clearable={false}
                      unclearableHint="An assignee can be changed to another member but not removed." />
                    {principalError && <div className="notice error" role="alert">{principalError}</div>}
                  </KVRow>
                ) : (
                  <>
                    <KVRow label="Assigned To">
                      {editingAssignee ? (
                        <span className="fd3-assign-wrap">
                          <input autoFocus className="fd3-assign-input"
                            value={assignedTo} onChange={e => setAssignedTo(e.target.value)}
                            onKeyDown={e => { if (e.key === 'Enter') void saveAssignee(); if (e.key === 'Escape') setEditingAssignee(false); }}
                            placeholder="username or email" />
                          <button className="fd3-assign-save" onClick={() => void saveAssignee()} disabled={assigneeSaving}>
                            {assigneeSaving ? '…' : '✓'}
                          </button>
                          <button className="fd3-assign-cancel" onClick={() => { setAssignedTo(currentFinding.assignedTo ?? ''); setEditingAssignee(false); }}>✕</button>
                        </span>
                      ) : (
                        <span className="fd3-assign-display" onClick={() => setEditingAssignee(true)}>
                          {currentFinding.assignedTo || <span className="fd3-muted">Unassigned</span>}
                          <span className="fd3-assign-edit-icon">✏</span>
                        </span>
                      )}
                    </KVRow>
                    <KVRow label="Assignment Group">
                      {editingGroup ? (
                        <span className="fd3-assign-wrap">
                          <input autoFocus className="fd3-assign-input"
                            value={assignmentGroup} onChange={e => setAssignmentGroup(e.target.value)}
                            onKeyDown={e => { if (e.key === 'Enter') void saveAssignmentGroup(); if (e.key === 'Escape') setEditingGroup(false); }}
                            placeholder="e.g. Security Operations" />
                          <button className="fd3-assign-save" onClick={() => void saveAssignmentGroup()} disabled={groupSaving}>
                            {groupSaving ? '…' : '✓'}
                          </button>
                          <button className="fd3-assign-cancel" onClick={() => setEditingGroup(false)}>✕</button>
                        </span>
                      ) : (
                        <span className="fd3-assign-display" onClick={() => setEditingGroup(true)}>
                          {assignmentGroup || <span className="fd3-muted">—</span>}
                          <span className="fd3-assign-edit-icon">✏</span>
                        </span>
                      )}
                    </KVRow>
                  </>
                )}
                {currentFinding.incidentId && (
                  <KVRow label="Incident ID">
                    <span className="mono fd3-incident-link">{currentFinding.incidentId}</span>
                  </KVRow>
                )}
                <KVRow label="First Observed">{fmtDt(currentFinding.firstObservedAt)}</KVRow>
                <KVRow label="Last Observed">{fmtDt(currentFinding.lastObservedAt)}</KVRow>
                {currentFinding.consecutiveMisses != null && currentFinding.consecutiveMisses > 0 && (
                  <KVRow label="Missed Scans">{currentFinding.consecutiveMisses}</KVRow>
                )}
                {currentFinding.autoCloseEligibleAt && (
                  <KVRow label="Auto-Close Eligible">{fmtDt(currentFinding.autoCloseEligibleAt)}</KVRow>
                )}
                {currentFinding.closedReason && (
                  <KVRow label="Closed Reason">{currentFinding.closedReason === 'AUTO_POLICY_PLATFORM_DEPRECATED'
                    ? 'Closed — policy deprecated by platform'
                    : currentFinding.closedReason === 'AUTO_POLICY_TENANT_DISABLED'
                      ? 'Closed — policy disabled for this tenant'
                      : currentFinding.closedReason.replace(/_/g, ' ')}</KVRow>
                )}
                {(currentFinding.closedReason === 'AUTO_POLICY_PLATFORM_DEPRECATED' || currentFinding.closedReason === 'AUTO_POLICY_TENANT_DISABLED') && (
                  <p className="fd3-muted">This closure does not indicate verified remediation.</p>
                )}
                {currentFinding.closedAt && (
                  <KVRow label="Closed At">{fmtDt(currentFinding.closedAt)}</KVRow>
                )}
              </div>

              {/* Impacted Software */}
              <div className="fd3-ci-sep" />
              <div className="fd3-panel-sub-title">IMPACTED SOFTWARE</div>
              <div className="fd3-kv-table">
                <KVRow label="Package">
                  {currentFinding.packageName ? (
                    <button
                      type="button"
                      className="btn-link mono"
                      onClick={() => navigate(pathForInventoryViewWithSearch('software-identities', { query: currentFinding.packageName }))}
                    >
                      {currentFinding.packageName}
                    </button>
                  ) : (
                    <span className="mono">—</span>
                  )}
                </KVRow>
                <KVRow label="Version">
                  <span className="mono">{currentFinding.packageVersion || '—'}</span>
                </KVRow>
                {relevantFix?.softwareEntities?.[0]?.ecosystem && (
                  <KVRow label="Vendor / Ecosystem">
                    <span>{relevantFix.softwareEntities[0].ecosystem}</span>
                  </KVRow>
                )}
                {currentFinding.isEol && (
                  <KVRow label="EOL Status">
                    <span className="fd3-eol-badge">End of Life</span>
                    {currentFinding.eolDate && <span className="fd3-muted"> · {fmtDate(currentFinding.eolDate)}</span>}
                  </KVRow>
                )}
              </div>

              {/* Fix Information */}
              {relevantFix && (
                <>
                  <div className="fd3-ci-sep" />
                  <div className="fd3-panel-sub-title">FIX INFORMATION</div>
                  <div className="fd3-kv-table">
                    <KVRow label="Fix ID">
                      <span className="mono" style={{ fontWeight: 700, letterSpacing: '0.04em' }}>
                        {relevantFix.id.slice(0, 8).toUpperCase()}
                      </span>
                    </KVRow>
                    <KVRow label="Fix Type">{fmt(relevantFix.fixType)}</KVRow>
                    <KVRow label="Summary">
                      <span style={{ fontSize: 12, lineHeight: 1.5 }}>{relevantFix.summary}</span>
                    </KVRow>
                    {relevantFix.softwareEntities?.length > 0 && (
                      <KVRow label="Affected Software">
                        <span style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                          {relevantFix.softwareEntities.map((e, i) => (
                            <span key={i} className="mono" style={{ fontSize: 11 }}>
                              {e.name}{e.version ? ` ${e.version}` : ''}{e.ecosystem ? ` (${e.ecosystem})` : ''}
                            </span>
                          ))}
                        </span>
                      </KVRow>
                    )}
                  </div>

                  {/* Full description — full-width, outside KVRow to avoid narrow column wrapping */}
                  {relevantFix.description && relevantFix.description !== relevantFix.summary && (
                    <details style={{ marginTop: 8 }}>
                      <summary style={{ cursor: 'pointer', color: 'var(--dp-accent)', userSelect: 'none', fontSize: 12, fontWeight: 500, listStyle: 'none', display: 'flex', alignItems: 'center', gap: 4 }}>
                        <span style={{ fontSize: 10 }}>▶</span> Show full description
                      </summary>
                      <FixDescriptionDetail description={relevantFix.description} />
                    </details>
                  )}
                </>
              )}
            </Panel>

            {/* 2. Affected Assets summary — stat cards */}
            {(() => {
              const assets = isGroupedFinding && affectedAssetsFromEvidence.length > 0
                ? affectedAssetsFromEvidence
                : null;
              const total = assets ? assets.length : 1;

              // External facing: environment contains production/external/internet/public hints
              const EXT_HINTS = ['prod', 'external', 'internet', 'public', 'dmz', 'edge', 'web'];
              const externalCount = assets
                ? assets.filter(a => EXT_HINTS.some(h => (a.environment ?? '').toLowerCase().includes(h))).length
                : (EXT_HINTS.some(h => (hostAsset?.environment ?? '').toLowerCase().includes(h)) ? 1 : 0);

              // Critical: businessCriticality === CRITICAL
              const criticalCount = assets
                ? assets.filter(a => a.businessCriticality === 'CRITICAL').length
                : (hostAsset?.businessCriticality?.toUpperCase() === 'CRITICAL' ? 1 : 0);

              const STAT: React.CSSProperties = {
                display: 'flex', flexDirection: 'column', alignItems: 'center',
                flex: 1, padding: '12px 8px', borderRight: '1px solid var(--dp-border)',
              };
              const NUM: React.CSSProperties = { fontSize: 28, fontWeight: 700, color: 'var(--dp-text)', lineHeight: 1 };
              const CAP: React.CSSProperties = { fontSize: 10, fontWeight: 600, letterSpacing: '0.07em', color: 'var(--dp-text-2)', textTransform: 'uppercase', marginTop: 4, textAlign: 'center' };

              return (
                <Panel title="Affected Assets">
                  <div style={{ margin: '-12px -16px' }}>
                    <div style={{ display: 'flex', borderBottom: '1px solid var(--dp-border)' }}>
                      <div style={STAT}>
                        <span style={NUM}>{total}</span>
                        <span style={CAP}>Total Assets</span>
                      </div>
                      <div style={STAT}>
                        <span style={{ ...NUM, color: externalCount > 0 ? '#c53030' : 'var(--dp-text)' }}>{externalCount}</span>
                        <span style={CAP}>External Facing</span>
                      </div>
                      <div style={{ ...STAT, borderRight: 'none' }}>
                        <span style={{ ...NUM, color: criticalCount > 0 ? '#9b2335' : 'var(--dp-text)' }}>{criticalCount}</span>
                        <span style={CAP}>Critical Assets</span>
                      </div>
                    </div>
                    <div style={{ padding: '8px 14px' }}>
                      <button className="fd3-asset-link" style={{ fontSize: 12 }}
                        onClick={() => setActiveTab('affected-assets')}>
                        View full asset list →
                      </button>
                    </div>
                  </div>
                </Panel>
              );
            })()}

            {/* 3. Asset Ownership */}
            {ownership && (canonicalOwnership ? (
              <Panel title="Asset Ownership">
                <div className="fd3-kv-table">
                  <KVRow label="Owner Team">{ownership.ownerTeam || findingOwnershipStatus(ownership).label}</KVRow>
                  <KVRow label="Status">{findingOwnershipStatus(ownership).label}</KVRow>
                </div>
                <details className="fd3-details">
                  <summary>Observed ownership evidence</summary>
                  <p className="fd3-muted">Raw values from {ownershipSource}. They do not decide the owner.</p>
                  <div className="fd3-kv-table">
                    <KVRow label="Owner Email">{ownership.ownerEmail || '—'}</KVRow>
                    <KVRow label="Managed By">{ownership.managedBy || '—'}</KVRow>
                    <KVRow label="Department">{ownership.department || '—'}</KVRow>
                    <KVRow label="Support Group">{ownership.supportGroup || '—'}</KVRow>
                    <KVRow label="Asset Assigned To">{ownership.assignedTo || '—'}</KVRow>
                    <KVRow label="Source">{ownershipSource}</KVRow>
                    <KVRow label="Last Ownership Sync">{fmtDt(currentFinding.ownershipSyncedAt)}</KVRow>
                  </div>
                </details>
              </Panel>
            ) : (
              <Panel title="Asset Ownership">
                <div className="fd3-kv-table">
                    <KVRow label="Owner">{ownership.displayName || 'Unassigned'}</KVRow>
                    <KVRow label="Owner Team">{ownership.ownerTeam || '—'}</KVRow>
                    <KVRow label="Owner Email">{ownership.ownerEmail || '—'}</KVRow>
                    <KVRow label="Managed By">{ownership.managedBy || '—'}</KVRow>
                    <KVRow label="Department">{ownership.department || '—'}</KVRow>
                    <KVRow label="Support Group">{ownership.supportGroup || '—'}</KVRow>
                    <KVRow label="Asset Assigned To">{ownership.assignedTo || '—'}</KVRow>
                    <KVRow label="Source">{ownershipSource}</KVRow>
                    <KVRow label="Authority">{ownership.authority || '—'}</KVRow>
                    <KVRow label="Last Ownership Sync">{fmtDt(currentFinding.ownershipSyncedAt)}</KVRow>
                  </div>
              </Panel>
            ))}

          </div>

          {/* ── RIGHT: CVE + Remediation ──────────────────────────────── */}
          <div className="fd3-col fd3-col-right">
            {isCryptoFinding ? (
              <Panel title="Crypto finding">
                <div className="fd3-kv-table">
                  <KVRow label="Type"><span className="status-badge status-badge--cbom">Crypto</span></KVRow>
                  <KVRow label="Rule"><span className="mono">{currentFinding.vulnerabilityId || '—'}</span></KVRow>
                  <KVRow label="Crypto asset">{currentFinding.packageName || '—'}</KVRow>
                  {typeof evidencePayload.detail === 'string' && evidencePayload.detail && (
                    <KVRow label="Detail"><span style={{ fontSize: 12, lineHeight: 1.5 }}>{evidencePayload.detail}</span></KVRow>
                  )}
                  {typeof evidencePayload.recommendation === 'string' && evidencePayload.recommendation && (
                    <KVRow label="Recommendation"><span style={{ fontSize: 12, lineHeight: 1.5 }}>{evidencePayload.recommendation}</span></KVRow>
                  )}
                  <KVRow label="Severity">
                    <span className={`severity-pill severity-${currentFinding.severity.toLowerCase()}`}>{currentFinding.severity}</span>
                  </KVRow>
                  <KVRow label="Risk Score">{currentFinding.riskScore.toFixed(1)}</KVRow>
                  {typeof evidencePayload.assessmentRunId === 'string' && (
                    <KVRow label="Assessment"><span className="mono">{evidencePayload.assessmentRunId}</span></KVRow>
                  )}
                  {typeof evidencePayload.rulePackage === 'string' && <KVRow label="Rule package">{evidencePayload.rulePackage}</KVRow>}
                  {typeof evidencePayload.evaluatorVersion === 'string' && <KVRow label="Evaluator">{evidencePayload.evaluatorVersion}</KVRow>}
                  {typeof evidencePayload.artifactChecksum === 'string' && (
                    <KVRow label="Artifact checksum"><span className="mono" style={{ fontSize: 10, wordBreak: 'break-all' }}>{evidencePayload.artifactChecksum}</span></KVRow>
                  )}
                  {typeof evidencePayload.completeness === 'number' && <KVRow label="Completeness">{Math.round(evidencePayload.completeness * 100)}%</KVRow>}
                  {typeof evidencePayload.assurance === 'number' && <KVRow label="Assurance">{Math.round(evidencePayload.assurance * 100)}%</KVRow>}
                  <KVRow label="Workflow state">{currentFinding.workflowSubstate || 'Active'}</KVRow>
                  <KVRow label="Verification">{currentFinding.verificationStatus || 'NOT_REQUIRED'}</KVRow>
                  {currentFinding.targetState && <KVRow label="Target state">{currentFinding.targetState}</KVRow>}
                  {currentFinding.verificationEvidence && <KVRow label="Verification evidence">{currentFinding.verificationEvidence}</KVRow>}
                </div>
              </Panel>
            ) : (<>
            <FixContextPanel cveId={currentFinding.vulnerabilityId} assetId={hostAssetId} />

            <Panel title="Vulnerability">
              <div className="fd3-kv-table">
                <KVRow label="CVE ID">
                  <button className="fd3-cve-link" onClick={() => navigate(pathForVulnRepoView('org-cves' as VulnerabilityIntelRouteView, cve))}>
                    {cve}
                  </button>
                </KVRow>
                {cveDetail?.summary.description && (
                  <KVRow label="Summary">
                    <span style={{ fontSize: 12, lineHeight: 1.5 }}>{cveDetail.summary.description}</span>
                  </KVRow>
                )}
                <KVRow label="Severity">
                  <span className={`severity-pill severity-${currentFinding.severity.toLowerCase()}`}>{currentFinding.severity}</span>
                </KVRow>
                <KVRow label="Risk Score">{currentFinding.riskScore.toFixed(1)}</KVRow>
                {currentFinding.findingsScore != null && (
                  <KVRow label="Findings Score">{currentFinding.findingsScore.toFixed(1)}</KVRow>
                )}
                {cveDetail?.summary.cvssScore != null && (
                  <KVRow label="Vulnerability Score (v3)">{cveDetail.summary.cvssScore.toFixed(1)}</KVRow>
                )}
                {cveDetail?.summary.publishedAt && (
                  <KVRow label="Date Published">{fmtDate(cveDetail.summary.publishedAt)}</KVRow>
                )}
                {cveDetail?.signals && (
                  <KVRow label="Exploit Exists">{cveDetail.signals.exploitAvailable ? 'Yes' : 'No'}</KVRow>
                )}
                {currentFinding.epss != null && (
                  <KVRow label="EPSS">{(currentFinding.epss * 100).toFixed(2)}%</KVRow>
                )}
                {cveDetail?.summary.modifiedAt && (
                  <KVRow label="Last Modified">{fmtDate(cveDetail.summary.modifiedAt)}</KVRow>
                )}
              </div>
            </Panel>
            </>)}

            {aiSolution?.data && (
              <Panel title="Remediation Guidance">
                {aiSolution.data.bottom_line && (
                  <div className="fd3-solution-summary">
                    <p className="fd3-solution-text">{aiSolution.data.bottom_line.summary}</p>
                  </div>
                )}
                {aiSolution.data.primary_fix && (
                  <div className="fd3-kv-table" style={{ marginTop: 10 }}>
                    <KVRow label="Action">{aiSolution.data.primary_fix.action}</KVRow>
                    {aiSolution.data.primary_fix.target_version && (
                      <KVRow label="Target Version"><span className="mono">{aiSolution.data.primary_fix.target_version}</span></KVRow>
                    )}
                    {aiSolution.data.primary_fix.verification && (
                      <KVRow label="Verification">{aiSolution.data.primary_fix.verification}</KVRow>
                    )}
                    {aiSolution.data.primary_fix.reboot_required != null && (
                      <KVRow label="Reboot Required">{aiSolution.data.primary_fix.reboot_required ? 'Yes' : 'No'}</KVRow>
                    )}
                  </div>
                )}
                {aiSolution.data.timeline && aiSolution.data.timeline.length > 0 && (
                  <div className="fd3-timeline">
                    {aiSolution.data.timeline.map((t, i) => (
                      <div key={i} className="fd3-timeline-item" style={{ borderLeftColor: t.color }}>
                        <div className="fd3-timeline-window">{t.window} · {t.label}</div>
                        <ul className="fd3-timeline-actions">
                          {t.actions.map((a, j) => <li key={j}>{a}</li>)}
                        </ul>
                      </div>
                    ))}
                  </div>
                )}
                {aiSolution.data.compensating_controls && aiSolution.data.compensating_controls.length > 0 && (
                  <details className="fd3-details">
                    <summary className="fd3-details-summary">Compensating Controls ({aiSolution.data.compensating_controls.length})</summary>
                    <div className="fd3-kv-table" style={{ marginTop: 8 }}>
                      {aiSolution.data.compensating_controls.map((c, i) => (
                        <KVRow key={i} label={c.control}>
                          <span className="fd3-muted">{c.effort} effort · {c.effectiveness} effectiveness</span>
                        </KVRow>
                      ))}
                    </div>
                  </details>
                )}
              </Panel>
            )}

          </div>
        </div>
      )}

      {/* ── AFFECTED ASSETS TAB ─────────────────────────────────────────── */}
      {activeTab === 'affected-assets' && (
        <div style={{ padding: '20px 0' }}>
          <div className="fd3-panel">
            <div className="fd3-panel-title">Affected Assets</div>
            <div className="fd3-panel-body" style={{ padding: 0 }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
                <thead>
                  <tr style={{ background: 'var(--dp-surface-2)', borderBottom: '2px solid var(--dp-border)' }}>
                    <th style={{ padding: '8px 16px', textAlign: 'left', fontWeight: 600, fontSize: 11, color: 'var(--dp-text-2)', letterSpacing: '0.06em' }}>ASSET ID</th>
                    <th style={{ padding: '8px 16px', textAlign: 'left', fontWeight: 600, fontSize: 11, color: 'var(--dp-text-2)', letterSpacing: '0.06em' }}>HOST NAME</th>
                    <th style={{ padding: '8px 16px', textAlign: 'left', fontWeight: 600, fontSize: 11, color: 'var(--dp-text-2)', letterSpacing: '0.06em' }}>SOFTWARE</th>
                    <th style={{ padding: '8px 16px', textAlign: 'left', fontWeight: 600, fontSize: 11, color: 'var(--dp-text-2)', letterSpacing: '0.06em' }}>VERSION</th>
                    <th style={{ padding: '8px 16px', textAlign: 'left', fontWeight: 600, fontSize: 11, color: 'var(--dp-text-2)', letterSpacing: '0.06em' }}>TYPE</th>
                  </tr>
                </thead>
                <tbody>
                  {isGroupedFinding && affectedAssetsFromEvidence.length > 0
                    ? affectedAssetsFromEvidence.map((a, i) => (
                        <tr key={i} style={{ borderBottom: '1px solid var(--dp-border)', cursor: a.assetId ? 'pointer' : 'default' }}
                          onClick={() => a.assetId && navigate(pathForInventoryHostAsset(a.assetId))}>
                          <td style={{ padding: '10px 16px', fontFamily: 'monospace', fontSize: 11, color: 'var(--dp-text-2)' }}>
                            {a.assetIdentifier || (a.componentId ? a.componentId.slice(0, 8).toUpperCase() : '—')}
                          </td>
                          <td style={{ padding: '10px 16px', fontWeight: 500, color: a.assetId ? 'var(--dp-accent)' : 'var(--dp-text)' }}>
                            {a.assetName || '—'}
                          </td>
                          <td style={{ padding: '10px 16px', fontFamily: 'monospace', fontSize: 12 }}>{a.packageName || '—'}</td>
                          <td style={{ padding: '10px 16px', fontFamily: 'monospace', fontSize: 12 }}>{a.version || '—'}</td>
                          <td style={{ padding: '10px 16px', color: 'var(--dp-text-2)', fontSize: 12 }}>{fmt(a.assetType)}</td>
                        </tr>
                      ))
                    : (
                        <tr style={{ borderBottom: '1px solid var(--dp-border)', cursor: (cbomComponentId || hostAssetId) ? 'pointer' : 'default' }}
                          onClick={() => {
                            if (cbomComponentId) navigate(pathForCbomComponent(cbomComponentId, `${location.pathname}${location.search}`));
                            else if (hostAssetId) navigate(pathForInventoryHostAsset(hostAssetId));
                          }}>
                          <td style={{ padding: '10px 16px', fontFamily: 'monospace', fontSize: 11, color: 'var(--dp-text-2)' }}>
                            {currentFinding.assetIdentifier || '—'}
                          </td>
                          <td style={{ padding: '10px 16px', fontWeight: 500, color: hostAssetId && !cbomComponentId ? 'var(--dp-accent)' : 'var(--dp-text)' }}>
                            {currentFinding.assetName || '—'}
                          </td>
                          <td style={{ padding: '10px 16px', fontFamily: 'monospace', fontSize: 12 }}>
                            {cbomComponentId ? (
                              <Link to={pathForCbomComponent(cbomComponentId, `${location.pathname}${location.search}`)} className="fd3-asset-link"
                                onClick={(event) => event.stopPropagation()}>
                                {currentFinding.packageName || 'Cryptographic asset'}
                              </Link>
                            ) : (currentFinding.packageName || '—')}
                          </td>
                          <td style={{ padding: '10px 16px', fontFamily: 'monospace', fontSize: 12 }}>{currentFinding.packageVersion || '—'}</td>
                          <td style={{ padding: '10px 16px', color: 'var(--dp-text-2)', fontSize: 12 }}>{fmt(currentFinding.assetType)}</td>
                        </tr>
                      )
                  }
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {renderModal()}
    </div>
  );
}
