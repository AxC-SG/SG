import { SUPPRESSION_KIND_LABEL, suppressionKind } from '../features/findings/suppressionKind';
import React from 'react';
import { useQuery } from '@tanstack/react-query';
import ReactDOM from 'react-dom';
import { Link, useSearchParams } from 'react-router-dom';
import { pathForFindingDetail, pathForConnectView, pathForVulnRepoView } from '../app/routes';
import { DEFAULT_EXPIRING_SOON_DAYS } from '../features/findings/types';
import type {
  ExceptionState,
  ExceptionType,
  Finding,
  FindingBulkWorkflowRequest,
  FindingQueueDefinition,
  FindingQueueUpsertRequest,
  FindingsFilterModel
} from '../features/findings/types';
import { CveTicketRoutingDialog } from '../features/findings/CveTicketRoutingDialog';
import { describeExceptionError } from '../features/findings/exceptionPolicy';
import { countCreatedTickets } from '../features/findings/ticketRouting';
import type { CveTicketTarget } from '../features/findings/useCveTicketRouting';
import { MultiGroupBy, type MultiGroupByOption } from '../components/MultiGroupBy';
import { PageFreshnessStatus, latestFreshnessValue } from '../components/PageFreshnessStatus';
import { Dialog } from '../components/Dialog';
import { ActiveFilterChips, Pager, ResultScope, type ActiveFilter } from '../components/QueueControls';
import {
  useFindingBacklogHealthQuery,
  useFindingDistributionsQuery,
  useFindingFiltersQuery,
  useFindingGroupsQueries,
  useFindingQueuesQuery,
  useFindingsQuery,
  useFindingSummaryQuery
} from '../features/findings/queries';
import { useFindingsCursorPaging, useFindingsQueryContext } from '../features/findings/hooks';
import { ApplicationPrincipalPicker } from '../features/ownership/ApplicationPrincipalPicker';
import { useOwnershipCoverageQuery, useOwnershipTeamsQuery } from '../features/ownership/queries';
import { findingOwnershipStatus } from '../features/ownership/resolvedOwnership';
import { FindingsSummaryWidgets, type SourceState } from '../features/findings/components/FindingsSummaryWidgets';
import { useRiskPolicyQuery } from '../features/cve-workbench/queries';
import { useActor } from '../features/auth/context';
import { canRunSecurityWorkflow } from '../features/auth/roles';
import { api } from '../api/client';
import { computeFindingPriorityScore, riskScoreLabel } from '../lib/riskScoring';

// ─── constants ────────────────────────────────────────────────────────────────

const PAGE_SIZE = 25;
const COL_VIS_KEY = 'findings-col-vis-v2';

const ALL_COLUMNS = [
  { key: 'findingId',      label: 'Finding ID',    alwaysVisible: true  },
  { key: 'cveId',          label: 'CVE ID',         alwaysVisible: true  },
  { key: 'asset',          label: 'Asset',          alwaysVisible: false },
  { key: 'owner',          label: 'Owner',          alwaysVisible: false },
  { key: 'ownershipStatus', label: 'Ownership Status', alwaysVisible: false },
  { key: 'supportGroup',   label: 'Support Group',  alwaysVisible: false },
  { key: 'package',        label: 'Package',        alwaysVisible: false },
  { key: 'severity',       label: 'Severity',       alwaysVisible: false },
  { key: 'status',         label: 'Status',         alwaysVisible: false },
  { key: 'creationSource', label: 'Created By',     alwaysVisible: false },
  { key: 'risk',           label: 'Risk',           alwaysVisible: false },
  { key: 'priority',      label: 'S.AI Priority',  alwaysVisible: false },
  { key: 'ownerGroup',     label: 'Owner Group',    alwaysVisible: false },
  { key: 'assignedTo',     label: 'Assigned To',    alwaysVisible: false },
  { key: 'dueDate',        label: 'Due Date',       alwaysVisible: false },
  { key: 'incidentId',       label: 'Incident ID',       alwaysVisible: false },
  { key: 'incidentStatus',   label: 'Inc. Status',       alwaysVisible: false },
  { key: 'suppressionRule',  label: 'Suppression Rule',  alwaysVisible: false },
  { key: 'firstObserved',    label: 'First Observed',    alwaysVisible: false },
  { key: 'lastObserved',     label: 'Last Observed',     alwaysVisible: false },
] as const;

type ColKey = typeof ALL_COLUMNS[number]['key'];

const DEFAULT_VISIBLE: ColKey[] = [
  'findingId', 'cveId', 'asset', 'owner', 'ownershipStatus', 'supportGroup', 'package',
  'severity', 'status', 'creationSource', 'risk', 'priority', 'ownerGroup', 'assignedTo', 'dueDate', 'incidentId',
];

const SEV_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH:     '#f97316',
  MEDIUM:   '#eab308',
  LOW:      '#22c55e',
  NONE:     '#9ca3af',
  UNKNOWN:  '#d1d5db',
};

const STATUS_COLORS: Record<string, string> = {
  OPEN:        '#3b82f6',
  RESOLVED:    '#22c55e',
  SUPPRESSED:  '#f59e0b',
  AUTO_CLOSED: '#9ca3af',
};

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, NONE: 4, UNKNOWN: 5,
};

const GROUP_OPTIONS: MultiGroupByOption[] = [
  { key: 'severity',        label: 'Severity'          },
  { key: 'status',          label: 'Status'            },
  { key: 'owner',           label: 'Owner'             },
  { key: 'assetName',       label: 'Asset'             },
  { key: 'packageName',     label: 'Package'           },
  { key: 'vulnerabilityId', label: 'Vulnerability ID'  },
];

// ─── column filter types ──────────────────────────────────────────────────────

type DueDateBand = 'overdue' | 'due-soon' | 'on-track' | 'no-sla' | null;

export type ColFilters = {
  findingId:  string;
  cveId:      string;
  asset:      string;
  owner:      string;
  supportGroup: string;
  package:    string;
  severity:   string[];
  status:     string[];
  creationSource: Array<'MANUAL' | 'AUTOMATIC'>;
  risk:       string;
  assignedTo: string;
  dueDate:    string;
  incidentId: string;
};

const DEFAULT_COL_FILTERS: ColFilters = {
  findingId: '', cveId: '', asset: '', owner: '', supportGroup: '', package: '',
  severity: [],
  status: [],
  creationSource: [],
  risk: '', assignedTo: '', dueDate: '', incidentId: '',
};

// ─── helpers ──────────────────────────────────────────────────────────────────

function textValue(v: unknown): string {
  return v == null ? '' : String(v);
}
function fmt(v: string | null | undefined): string {
  return textValue(v).replace(/[_-]+/g, ' ').toLowerCase().replace(/\b\w/g, c => c.toUpperCase());
}
function severityClass(s: string | null | undefined) { return `severity-pill severity-${textValue(s || 'UNKNOWN').toLowerCase()}`; }
function statusClass(s: string | null | undefined)   { return `status-pill status-${textValue(s || 'UNKNOWN').toLowerCase()}`; }
function statusLabel(row: Finding): string {
  const status = textValue(row.status).toUpperCase();
  if (status === 'SUPPRESSED') {
    return SUPPRESSION_KIND_LABEL[suppressionKind(row)];
  }
  if (status === 'AUTO_CLOSED') return 'Closed';
  return fmt(status);
}

function loadVis(): Set<ColKey> {
  try {
    const raw = localStorage.getItem(COL_VIS_KEY);
    if (raw) { const p = JSON.parse(raw); if (Array.isArray(p)) return new Set(p as ColKey[]); }
  } catch { /**/ }
  return new Set(DEFAULT_VISIBLE);
}

function ownershipDisplayName(row: Finding): string {
  return row.ownership?.displayName || 'Unassigned';
}

function ownershipSupportGroup(row: Finding): string {
  return row.ownership?.supportGroup || '';
}

function applyColFilters(rows: Finding[], f: ColFilters, dueDateBand: DueDateBand): Finding[] {
  const now = Date.now();
  const sevenDays = 7 * 24 * 3600 * 1000;
  return rows.filter(r => {
    if (f.findingId && !textValue(r.displayId || r.id).toLowerCase().includes(f.findingId.toLowerCase())) return false;
    if (f.cveId && !textValue(r.vulnerabilityId).toLowerCase().includes(f.cveId.toLowerCase())) return false;
    if (f.asset && !textValue(r.assetName).toLowerCase().includes(f.asset.toLowerCase())) return false;
    if (f.owner && !ownershipDisplayName(r).toLowerCase().includes(f.owner.toLowerCase())) return false;
    if (f.supportGroup && !ownershipSupportGroup(r).toLowerCase().includes(f.supportGroup.toLowerCase())) return false;
    if (f.package && !textValue(r.packageName).toLowerCase().includes(f.package.toLowerCase())) return false;
    if (f.severity.length > 0 && !f.severity.includes(r.severity)) return false;
    if (f.status.length > 0 && !f.status.includes(r.status)) return false;
    if (f.creationSource.length > 0 && !f.creationSource.includes(r.creationSource)) return false;
    if (f.assignedTo && !(r.assignedTo ?? '').toLowerCase().includes(f.assignedTo.toLowerCase())) return false;
    if (f.incidentId && !(r.incidentId ?? '').toLowerCase().includes(f.incidentId.toLowerCase())) return false;
    if (f.risk) { const min = parseFloat(f.risk); if (!isNaN(min) && r.riskScore < min) return false; }
    if (dueDateBand) {
      const due = r.dueAt ? new Date(r.dueAt).getTime() : null;
      if (dueDateBand === 'overdue')  return r.status === 'OPEN' && !!due && due < now;
      if (dueDateBand === 'due-soon') return r.status === 'OPEN' && !!due && due >= now && due < now + sevenDays;
      if (dueDateBand === 'on-track') return r.status === 'OPEN' && !!due && due >= now + sevenDays;
      if (dueDateBand === 'no-sla')   return r.status === 'OPEN' && !due;
    }
    return true;
  });
}

// Each widget source reports its own state, so one failed summary never zeroes or hides the others.
function sourceState(query: { data?: unknown; isError: boolean }): SourceState {
  if (query.data !== undefined) return query.isError ? 'stale' : 'ready';
  return query.isError ? 'error' : 'pending';
}

// ─── main component ───────────────────────────────────────────────────────────

export function FindingsPage() {
  const actor = useActor();
  const canMutateFindings = canRunSecurityWorkflow(actor);
  const [searchParams, setSearchParams] = useSearchParams();

  // ── filter state ───────────────────────────────────────────────────────────
  const [colFilters, setColFilters] = React.useState<ColFilters>(() => ({
    ...DEFAULT_COL_FILTERS,
    severity: searchParams.getAll('severity').length ? searchParams.getAll('severity') : DEFAULT_COL_FILTERS.severity,
    status:   searchParams.getAll('status').length   ? searchParams.getAll('status')   : DEFAULT_COL_FILTERS.status,
    creationSource: searchParams.getAll('creationSource').length
      ? searchParams.getAll('creationSource').filter((value): value is 'MANUAL' | 'AUTOMATIC' => value === 'MANUAL' || value === 'AUTOMATIC')
      : DEFAULT_COL_FILTERS.creationSource,
    cveId:    searchParams.get('vulnerabilityId') ?? '',
    package:  searchParams.get('packageName') ?? '',
    asset:    searchParams.get('assetName') ?? '',
  }));
  const [dueDateBand, setDueDateBand] = React.useState<DueDateBand>(null);
  const [assetTypeFilter, setAssetTypeFilter] = React.useState<string[]>(() => searchParams.getAll('assetType'));
  const [openColFilter, setOpenColFilter] = React.useState<ColKey | null>(null);
  const [filterAnchorPos, setFilterAnchorPos] = React.useState<{ top: number; left: number } | null>(null);
  const colFilterRef = React.useRef<HTMLDivElement | null>(null);

  // ── ui state ───────────────────────────────────────────────────────────────
  const [visibleCols, setVisibleCols] = React.useState<Set<ColKey>>(loadVis);
  const [showColVis, setShowColVis] = React.useState(false);
  const colVisRef = React.useRef<HTMLDivElement | null>(null);
  const [groupFilter, setGroupFilter] = React.useState<{ field: string; value: string } | null>(null);
  const [unassignedOnly, setUnassignedOnly] = React.useState(false);
  // Canonical owner filters by stable team ID (plan §9.7); offered only once findings ownership is canonical.
  const [ownerTeamFilter, setOwnerTeamFilter] = React.useState('');
  const [ownershipStatusFilter, setOwnershipStatusFilter] = React.useState<'' | 'OWNED' | 'UNOWNED' | 'CONFLICT'>('');
  const findingsOwnershipCoverage = useOwnershipCoverageQuery('FINDINGS');
  const canonicalFindingOwnership = findingsOwnershipCoverage.data?.authorityState === 'CANONICAL';
  const ownerTeamsQuery = useOwnershipTeamsQuery('', 'ACTIVE', canonicalFindingOwnership);
  const ownerTeams = ownerTeamsQuery.data ?? [];
  // Once findings ownership is canonical the free-text Owner Group is gone and Support Group is evidence only: the
  // columns and filters follow the wave (Release 3 F2), and the server ignores both free-text filters.
  const columns = React.useMemo(() => ALL_COLUMNS
    .filter(c => !(canonicalFindingOwnership && c.key === 'ownerGroup'))
    .map(c => (canonicalFindingOwnership && c.key === 'supportGroup' ? { ...c, label: 'Support Group (evidence)' } : c)),
  [canonicalFindingOwnership]);
  // Exception filters (MVP §9.9): exception state, independent of the owner filters above.
  const [exceptionTypeFilter, setExceptionTypeFilter] = React.useState<'' | ExceptionType>('');
  const [exceptionStateFilter, setExceptionStateFilter] = React.useState<'' | ExceptionState>('');
  const [suppressionRuleFilter, setSuppressionRuleFilter] = React.useState('');
  const [expiringSoonFilter, setExpiringSoonFilter] = React.useState(false);
  const suppressionRulesQuery = useQuery({
    queryKey: ['suppression-rules'],
    queryFn: () => api.listSuppressionRules(),
    enabled: canMutateFindings,
    staleTime: 60_000,
  });
  const suppressionRules = suppressionRulesQuery.data ?? [];
  const [incidentLinked, setIncidentLinked] = React.useState(false);
  const [groupBy, setGroupBy] = React.useState<string[]>([]);
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(new Set());
  const [actionModal, setActionModal] = React.useState<ActionType | null>(null);
  const [actionLoading, setActionLoading] = React.useState(false);
  const [actionError, setActionError] = React.useState('');
  const [actionNotice, setActionNotice] = React.useState<{ tone: 'info' | 'success' | 'error'; message: string } | null>(null);
  const [showMoreActions, setShowMoreActions] = React.useState(false);
  const moreActionsRef = React.useRef<HTMLDivElement | null>(null);

  // action form
  const [deferReason, setDeferReason] = React.useState('');
  const [deferExpiry, setDeferExpiry] = React.useState('');
  const [fpJustification, setFpJustification] = React.useState('');
  const [duplicateOf, setDuplicateOf] = React.useState('');
  // CVE ticket dialogs open one after another, one per selected CVE; the run's counts feed the closing notice.
  const [ticketQueue, setTicketQueue] = React.useState<CveTicketTarget[]>([]);
  const ticketRun = React.useRef({ cves: 0, tickets: 0, failed: 0, total: 0 });
  const [assignGroupTarget, setAssignGroupTarget] = React.useState('');
  const [assigneePrincipalId, setAssigneePrincipalId] = React.useState<string | null>(null);
  const [queueDialogMode, setQueueDialogMode] = React.useState<'create' | 'edit' | null>(null);
  const [queueDialogTarget, setQueueDialogTarget] = React.useState<FindingQueueDefinition | null>(null);
  const [queueTitle, setQueueTitle] = React.useState('');
  const [queueDescription, setQueueDescription] = React.useState('');
  const [queueSetAsDefault, setQueueSetAsDefault] = React.useState(false);
  const [queueActionLoading, setQueueActionLoading] = React.useState(false);
  const [queueActionError, setQueueActionError] = React.useState('');

  // ── queries ────────────────────────────────────────────────────────────────
  const policyQuery = useRiskPolicyQuery();
  const filtersQuery = useFindingFiltersQuery();
  const queuesQuery = useFindingQueuesQuery();
  const filterValues = filtersQuery.data;

  const adHocFilterModel = React.useMemo<FindingsFilterModel>(() => ({
    groupField: groupFilter?.field,
    groupValue: groupFilter?.value,
    unassignedOnly: unassignedOnly || undefined,
    severity: colFilters.severity.length > 0 ? colFilters.severity : undefined,
    status: colFilters.status.length > 0 ? colFilters.status : undefined,
    creationSource: colFilters.creationSource.length > 0 ? colFilters.creationSource : undefined,
    vulnerabilityId: colFilters.cveId.trim() || undefined,
    packageName: colFilters.package.trim() || undefined,
    assignedTo: colFilters.assignedTo.trim() || undefined,
    dueDateBand: dueDateBand ?? undefined,
    assetName: colFilters.asset.trim() || undefined,
    supportGroup: !canonicalFindingOwnership && colFilters.supportGroup.trim() || undefined,
    incidentLinked: incidentLinked || colFilters.incidentId.trim().length > 0 || undefined,
    assetType: assetTypeFilter.length > 0 ? assetTypeFilter : undefined,
    ownerTeamId: canonicalFindingOwnership && ownerTeamFilter ? ownerTeamFilter : undefined,
    ownershipStatus: canonicalFindingOwnership && ownershipStatusFilter ? ownershipStatusFilter : undefined,
    exceptionType: exceptionTypeFilter ? [exceptionTypeFilter] : undefined,
    exceptionState: exceptionStateFilter ? [exceptionStateFilter] : undefined,
    suppressionRuleId: suppressionRuleFilter || undefined,
    expiringSoon: expiringSoonFilter || undefined,
    expiringSoonDays: expiringSoonFilter ? DEFAULT_EXPIRING_SOON_DAYS : undefined,
  }), [colFilters, dueDateBand, assetTypeFilter, groupFilter, unassignedOnly, incidentLinked,
    canonicalFindingOwnership, ownerTeamFilter, ownershipStatusFilter,
    exceptionTypeFilter, exceptionStateFilter, suppressionRuleFilter, expiringSoonFilter]);

  const availableQueues = queuesQuery.data ?? [];
  const {
    activeQueueKey,
    setActiveQueueKey,
    personalQueues,
    defaultQueue,
    activeQueryContext,
  } = useFindingsQueryContext({
    searchParams,
    setSearchParams,
    availableQueues,
    adHocFilterModel,
  });
  const {
    page,
    setPage,
    setPageCursors,
    effectiveServerFilterModel,
  } = useFindingsCursorPaging(activeQueryContext.queueKey, adHocFilterModel, PAGE_SIZE);

  // main table query — uses active column filters
  const findingsQuery = useFindingsQuery({
    ...effectiveServerFilterModel,
  });
  // Widgets describe the selected queue; list drill-downs must not erase its totals.
  const widgetFilters = React.useMemo(() => ({ queueKey: activeQueryContext.queueKey }), [activeQueryContext.queueKey]);
  const summaryQuery = useFindingSummaryQuery(widgetFilters);
  const distributionsQuery = useFindingDistributionsQuery(widgetFilters);
  const backlogHealthQuery = useFindingBacklogHealthQuery(widgetFilters);

  const allRows  = React.useMemo(() => findingsQuery.data?.items ?? [], [findingsQuery.data]);
  const totalItems = findingsQuery.data?.totalItems ?? 0;
  const totalPages = findingsQuery.data?.totalPages ?? 0;
  const nextCursor = findingsQuery.data?.nextCursor ?? null;
  const initialLoading = findingsQuery.isLoading && !findingsQuery.data;
  const refreshingResults = findingsQuery.isFetching && !!findingsQuery.data;
  const loading = initialLoading || refreshingResults;
  const latestDataUpdate = latestFreshnessValue([
    findingsQuery.dataUpdatedAt,
    summaryQuery.dataUpdatedAt,
    distributionsQuery.dataUpdatedAt,
    backlogHealthQuery.dataUpdatedAt,
  ]);
  const rows = React.useMemo(
    () => applyColFilters(allRows, colFilters, dueDateBand),
    [allRows, colFilters, dueDateBand]
  );

  const groupQueries = useFindingGroupsQueries(groupBy, widgetFilters);
  const groupCards = groupBy.map((key, index) => ({
    key,
    label: GROUP_OPTIONS.find(option => option.key === key)?.label ?? key,
    items: groupQueries[index]?.data ?? [],
  }));

  // ── widget data computations ───────────────────────────────────────────────

  const severityCounts = React.useMemo(() => {
    const map = new Map<string, number>();
    (distributionsQuery.data?.severityCounts ?? []).forEach((bucket) => map.set(bucket.key, bucket.count));
    return map;
  }, [distributionsQuery.data]);

  const statusCounts = React.useMemo(() => {
    const map = new Map<string, number>();
    (distributionsQuery.data?.statusCounts ?? []).forEach((bucket) => map.set(bucket.key, bucket.count));
    return map;
  }, [distributionsQuery.data]);

  const assetCounts = React.useMemo(
    () => (distributionsQuery.data?.topAssets ?? []).map((item) => [item.assetName, item.count] as const),
    [distributionsQuery.data]
  );

  // Zero placeholders only feed charts the widgets hide until the backlog source has loaded.
  const dueDateCounts = backlogHealthQuery.data ?? { overdue: 0, dueSoon: 0, onTrack: 0, noSla: 0 };
  const editableActiveQueue = React.useMemo(
    () => personalQueues.find((queue) => queue.key === activeQueryContext.queueKey) ?? null,
    [activeQueryContext.queueKey, personalQueues]
  );
  const queueActionTarget = React.useMemo(
    () => editableActiveQueue
      ?? (defaultQueue?.editable ? defaultQueue : null)
      ?? personalQueues.find((queue) => queue.editable) ?? null,
    [defaultQueue, editableActiveQueue, personalQueues]
  );

  // ── outside click ──────────────────────────────────────────────────────────
  React.useEffect(() => {
    function onDown(e: MouseEvent) {
      if (colFilterRef.current && !colFilterRef.current.contains(e.target as Node)) { setOpenColFilter(null); setFilterAnchorPos(null); }
      if (colVisRef.current && !colVisRef.current.contains(e.target as Node)) setShowColVis(false);
      if (moreActionsRef.current && !moreActionsRef.current.contains(e.target as Node)) setShowMoreActions(false);
    }
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, []);

  // ── widget click helpers ───────────────────────────────────────────────────
  function filterBySeverity(sev: string) {
    if (activeQueryContext.baseFilter.severity && !activeQueryContext.baseFilter.severity.includes(sev)) return;
    const toggled = colFilters.severity.length===1 && colFilters.severity[0]===sev;
    setColFilters(p=>({...p, severity: toggled ? [] : [sev], status: []}));
    setDueDateBand(null);
    setPage(0);
  }
  function filterByStatus(s: string) {
    if (activeQueryContext.baseFilter.status && !activeQueryContext.baseFilter.status.includes(s)) return;
    const toggled = colFilters.status.length===1 && colFilters.status[0]===s;
    setColFilters(p=>({...p, status: toggled ? [] : [s], severity: []}));
    setDueDateBand(null);
    setPage(0);
  }
  function filterByAsset(name: string) {
    setColFilters(p=>({...p, asset: p.asset===name ? '' : name}));
    setDueDateBand(null);
    setPage(0);
  }
  function filterByDueBand(band: DueDateBand) {
    if (band && activeQueryContext.baseFilter.dueDateBand && activeQueryContext.baseFilter.dueDateBand !== band) return;
    setDueDateBand(prev => prev===band ? null : band);
    setPage(0);
  }

  function mergeQueueFilter(baseFilter: FindingsFilterModel, adHocFilters: FindingsFilterModel): FindingsFilterModel {
    return {
      severity: adHocFilters.severity && adHocFilters.severity.length > 0 ? adHocFilters.severity : baseFilter.severity,
      status: adHocFilters.status && adHocFilters.status.length > 0 ? adHocFilters.status : baseFilter.status,
      decisionState: adHocFilters.decisionState && adHocFilters.decisionState.length > 0 ? adHocFilters.decisionState : baseFilter.decisionState,
      creationSource: adHocFilters.creationSource && adHocFilters.creationSource.length > 0 ? adHocFilters.creationSource : baseFilter.creationSource,
      matchMethod: adHocFilters.matchMethod && adHocFilters.matchMethod.length > 0 ? adHocFilters.matchMethod : baseFilter.matchMethod,
      vexStatus: adHocFilters.vexStatus && adHocFilters.vexStatus.length > 0 ? adHocFilters.vexStatus : baseFilter.vexStatus,
      vexFreshness: adHocFilters.vexFreshness && adHocFilters.vexFreshness.length > 0 ? adHocFilters.vexFreshness : baseFilter.vexFreshness,
      vexProvider: adHocFilters.vexProvider && adHocFilters.vexProvider.length > 0 ? adHocFilters.vexProvider : baseFilter.vexProvider,
      minConfidence: adHocFilters.minConfidence ?? baseFilter.minConfidence,
      vulnerabilityId: adHocFilters.vulnerabilityId ?? baseFilter.vulnerabilityId,
      packageName: adHocFilters.packageName ?? baseFilter.packageName,
      ecosystem: adHocFilters.ecosystem ?? baseFilter.ecosystem,
      ownerGroup: adHocFilters.ownerGroup ?? baseFilter.ownerGroup,
      assignedTo: adHocFilters.assignedTo ?? baseFilter.assignedTo,
      unassignedOnly: adHocFilters.unassignedOnly ?? baseFilter.unassignedOnly,
      incidentLinked: adHocFilters.incidentLinked ?? baseFilter.incidentLinked,
      dueDateBand: adHocFilters.dueDateBand ?? baseFilter.dueDateBand,
      assetName: adHocFilters.assetName ?? baseFilter.assetName,
      supportGroup: adHocFilters.supportGroup ?? baseFilter.supportGroup,
      patchAvailable: adHocFilters.patchAvailable ?? baseFilter.patchAvailable,
      suppressedUntilBand: adHocFilters.suppressedUntilBand ?? baseFilter.suppressedUntilBand,
      ownerTeamId: adHocFilters.ownerTeamId ?? baseFilter.ownerTeamId,
      ownershipStatus: adHocFilters.ownershipStatus ?? baseFilter.ownershipStatus,
      exceptionType: adHocFilters.exceptionType ?? baseFilter.exceptionType,
      exceptionState: adHocFilters.exceptionState ?? baseFilter.exceptionState,
      suppressionRuleId: adHocFilters.suppressionRuleId ?? baseFilter.suppressionRuleId,
      expiringSoon: adHocFilters.expiringSoon ?? baseFilter.expiringSoon,
      expiringSoonDays: adHocFilters.expiringSoonDays ?? baseFilter.expiringSoonDays,
    };
  }

  function openCreateQueueDialog() {
    setQueueDialogMode('create');
    setQueueDialogTarget(null);
    setQueueTitle(activeQueryContext.title === 'All Findings' ? 'My Queue' : activeQueryContext.title);
    setQueueDescription('');
    setQueueSetAsDefault(false);
    setQueueActionError('');
  }

  function openEditQueueDialog(queue: FindingQueueDefinition) {
    setQueueDialogMode('edit');
    setQueueDialogTarget(queue);
    setQueueTitle(queue.title);
    setQueueDescription(queue.description ?? '');
    setQueueSetAsDefault(queue.isDefault);
    setQueueActionError('');
  }

  function closeQueueDialog() {
    setQueueDialogMode(null);
    setQueueDialogTarget(null);
    setQueueTitle('');
    setQueueDescription('');
    setQueueSetAsDefault(false);
    setQueueActionError('');
  }

  async function refreshQueueWorkspace(nextQueueKey?: string | null) {
    const refreshed = await queuesQuery.refetch();
    const refreshedQueues = refreshed.data ?? [];
    if (nextQueueKey) {
      setActiveQueueKey(nextQueueKey);
    } else if (!refreshedQueues.some((queue) => queue.key === activeQueueKey)) {
      setActiveQueueKey(refreshedQueues.find((queue) => queue.isDefault)?.key ?? 'all-findings');
    }
      await Promise.all([
        findingsQuery.refetch(),
        summaryQuery.refetch(),
        distributionsQuery.refetch(),
        backlogHealthQuery.refetch(),
      ]);
  }

  async function saveQueue() {
    const effectiveFilter = queueDialogMode === 'edit' && queueDialogTarget
      ? queueDialogTarget.filter
      : mergeQueueFilter(activeQueryContext.baseFilter, activeQueryContext.adHocFilters);
    const payload: FindingQueueUpsertRequest = {
      title: queueTitle.trim(),
      description: queueDescription.trim() || undefined,
      filter: effectiveFilter,
      sourceQueueKey: activeQueryContext.queueKey,
      setAsDefault: queueSetAsDefault,
    };
    setQueueActionLoading(true);
    setQueueActionError('');
    try {
      const saved = queueDialogMode === 'edit' && queueDialogTarget
        ? await api.updateFindingQueue(queueDialogTarget.key, payload)
        : await api.createFindingQueue(payload);
      closeQueueDialog();
      await refreshQueueWorkspace(saved.key);
    } catch (error) {
      setQueueActionError(error instanceof Error ? error.message : String(error));
    } finally {
      setQueueActionLoading(false);
    }
  }

  async function duplicateQueue(queue: FindingQueueDefinition) {
    setQueueActionLoading(true);
    setQueueActionError('');
    try {
      const duplicated = await api.duplicateFindingQueue(queue.key);
      await refreshQueueWorkspace(duplicated.key);
    } catch (error) {
      setQueueActionError(error instanceof Error ? error.message : String(error));
    } finally {
      setQueueActionLoading(false);
    }
  }

  async function setDefaultQueue(queue: FindingQueueDefinition) {
    setQueueActionLoading(true);
    setQueueActionError('');
    try {
      await api.setDefaultFindingQueue(queue.key);
      await refreshQueueWorkspace(queue.key);
    } catch (error) {
      setQueueActionError(error instanceof Error ? error.message : String(error));
    } finally {
      setQueueActionLoading(false);
    }
  }

  async function deleteQueue(queue: FindingQueueDefinition) {
    if (!window.confirm(`Delete saved queue "${queue.title}"?`)) return;
    setQueueActionLoading(true);
    setQueueActionError('');
    try {
      await api.deleteFindingQueue(queue.key);
      const fallbackQueue = defaultQueue?.key === queue.key ? 'all-findings' : activeQueueKey === queue.key
        ? (availableQueues.find((candidate) => candidate.isDefault && candidate.key !== queue.key)?.key ?? 'all-findings')
        : null;
      await refreshQueueWorkspace(fallbackQueue);
    } catch (error) {
      setQueueActionError(error instanceof Error ? error.message : String(error));
    } finally {
      setQueueActionLoading(false);
    }
  }

  // ── filter helpers ─────────────────────────────────────────────────────────
  function setColFilter<K extends keyof ColFilters>(key: K, val: ColFilters[K]) {
    setColFilters(prev=>({...prev,[key]:val}));
    setPage(0);
  }
  function toggleSeverityFilter(v: string) {
    setColFilters(prev=>({ ...prev, severity: prev.severity.includes(v) ? prev.severity.filter(s=>s!==v) : [...prev.severity,v] }));
    setPage(0);
  }
  function toggleStatusFilter(v: string) {
    setColFilters(prev=>({ ...prev, status: prev.status.includes(v) ? prev.status.filter(s=>s!==v) : [...prev.status,v] }));
    setPage(0);
  }
  function toggleCreationSourceFilter(v: 'MANUAL' | 'AUTOMATIC') {
    setColFilters(prev=>({
      ...prev,
      creationSource: prev.creationSource.includes(v)
        ? prev.creationSource.filter(source=>source!==v)
        : [...prev.creationSource, v]
    }));
    setPage(0);
  }
  function hasColFilter(key: ColKey): boolean {
    if (key==='severity') return colFilters.severity.length>0;
    if (key==='status')   return colFilters.status.length>0;
    if (key==='creationSource') return colFilters.creationSource.length>0;
    if (key==='findingId') return !!colFilters.findingId;
    if (key==='cveId')    return !!colFilters.cveId;
    if (key==='asset')    return !!colFilters.asset;
    if (key==='owner')    return !!colFilters.owner;
    if (key==='supportGroup') return !!colFilters.supportGroup;
    if (key==='package')  return !!colFilters.package;
    if (key==='risk')     return !!colFilters.risk;
    if (key==='assignedTo') return !!colFilters.assignedTo;
    if (key==='dueDate')  return !!dueDateBand || !!colFilters.dueDate;
    if (key==='incidentId') return !!colFilters.incidentId;
    return false;
  }
  function clearColFilter(key: ColKey) {
    if (key==='severity')   setColFilter('severity',[]);
    else if (key==='status') setColFilter('status',[]);
    else if (key==='creationSource') setColFilter('creationSource',[]);
    else if (key==='findingId') setColFilter('findingId','');
    else if (key==='cveId')  setColFilter('cveId','');
    else if (key==='asset')  setColFilter('asset','');
    else if (key==='owner') setColFilter('owner','');
    else if (key==='supportGroup') setColFilter('supportGroup','');
    else if (key==='package') setColFilter('package','');
    else if (key==='risk')   setColFilter('risk','');
    else if (key==='assignedTo') setColFilter('assignedTo','');
    else if (key==='dueDate') { setColFilter('dueDate',''); setDueDateBand(null); }
    else if (key==='incidentId') setColFilter('incidentId','');
  }
  function clearAllFilters() {
    setColFilters(DEFAULT_COL_FILTERS);
    setGroupFilter(null);
    setUnassignedOnly(false);
    setIncidentLinked(false);
    setAssetTypeFilter([]);
    setDueDateBand(null);
    setOwnerTeamFilter('');
    setOwnershipStatusFilter('');
    setExceptionTypeFilter('');
    setExceptionStateFilter('');
    setSuppressionRuleFilter('');
    setExpiringSoonFilter(false);
    setPage(0);
  }

  // active filter chips (server-side only for now)
  // Every narrowing filter, including the page-local column filters, is shown as a removable chip.
  const activeChips: ActiveFilter[] = [];
  if (groupFilter) activeChips.push({ key: 'group', label: GROUP_OPTIONS.find(option => option.key === groupFilter.field)?.label ?? groupFilter.field, value: groupFilter.value, onRemove: () => setGroupFilter(null) });
  if (unassignedOnly) activeChips.push({ key: 'unassigned', label: 'Remediation', value: 'Unassigned', onRemove: () => setUnassignedOnly(false) });
  if (incidentLinked) activeChips.push({ key: 'incident-linked', label: 'Incident', value: 'Linked', onRemove: () => setIncidentLinked(false) });
  if (colFilters.findingId) activeChips.push({ key:'findingId', label:'Finding ID', value: colFilters.findingId, onRemove:()=>setColFilter('findingId','') });
  if (colFilters.severity.length>0) activeChips.push({ key:'severity', label:'Severity', value: colFilters.severity.join(', '), onRemove:()=>setColFilter('severity',[]) });
  if (colFilters.status.length>0)   activeChips.push({ key:'status', label:'Status', value: colFilters.status.map(fmt).join(', '), onRemove:()=>setColFilter('status',[]) });
  if (colFilters.creationSource.length>0) activeChips.push({ key:'creationSource', label:'Created By', value: colFilters.creationSource.map(fmt).join(', '), onRemove:()=>setColFilter('creationSource',[]) });
  if (colFilters.cveId)    activeChips.push({ key:'cveId', label:'CVE', value: colFilters.cveId, onRemove:()=>setColFilter('cveId','') });
  if (colFilters.package)  activeChips.push({ key:'package', label:'Package', value: colFilters.package, onRemove:()=>setColFilter('package','') });
  if (colFilters.asset)    activeChips.push({ key:'asset', label:'Asset', value: colFilters.asset, onRemove:()=>setColFilter('asset','') });
  if (colFilters.owner)    activeChips.push({ key:'owner', label:'Owner', value: colFilters.owner, onRemove:()=>setColFilter('owner','') });
  if (!canonicalFindingOwnership && colFilters.supportGroup) activeChips.push({ key:'supportGroup', label:'Support Group', value: colFilters.supportGroup, onRemove:()=>setColFilter('supportGroup','') });
  if (colFilters.assignedTo) activeChips.push({ key:'assignedTo', label:'Assigned', value: colFilters.assignedTo, onRemove:()=>setColFilter('assignedTo','') });
  if (colFilters.incidentId) activeChips.push({ key:'incidentId', label:'Incident ID', value: colFilters.incidentId, onRemove:()=>setColFilter('incidentId','') });
  if (colFilters.risk)     activeChips.push({ key:'risk', label:'Risk at least', value: colFilters.risk, onRemove:()=>setColFilter('risk','') });
  if (dueDateBand)         activeChips.push({ key:'dueDateBand', label:'SLA', value: fmt(dueDateBand), onRemove:()=>setDueDateBand(null) });
  if (assetTypeFilter.length>0) activeChips.push({ key:'assetType', label:'Asset Type', value: assetTypeFilter.map(fmt).join(', '), onRemove:()=>setAssetTypeFilter([]) });
  if (canonicalFindingOwnership && ownerTeamFilter) activeChips.push({ key:'ownerTeam', label:'Owner Team', value: ownerTeams.find(t=>t.id===ownerTeamFilter)?.name ?? 'Selected team', onRemove:()=>setOwnerTeamFilter('') });
  if (exceptionTypeFilter) activeChips.push({ key:'exceptionType', label:'Exception Type', value: fmt(exceptionTypeFilter), onRemove:()=>setExceptionTypeFilter('') });
  if (exceptionStateFilter) activeChips.push({ key:'exceptionState', label:'Exception State', value: fmt(exceptionStateFilter), onRemove:()=>setExceptionStateFilter('') });
  if (suppressionRuleFilter) activeChips.push({ key:'suppressionRule', label:'Suppression Rule', value: suppressionRules.find(r=>r.id===suppressionRuleFilter)?.name ?? 'Selected rule', onRemove:()=>setSuppressionRuleFilter('') });
  if (expiringSoonFilter) activeChips.push({ key:'expiringSoon', label:'Expiring', value: `Within ${DEFAULT_EXPIRING_SOON_DAYS} days`, onRemove:()=>setExpiringSoonFilter(false) });
  if (canonicalFindingOwnership && ownershipStatusFilter) activeChips.push({ key:'ownershipStatus', label:'Ownership', value: fmt(ownershipStatusFilter), onRemove:()=>setOwnershipStatusFilter('') });

  // ── selection ──────────────────────────────────────────────────────────────
  function toggleSelect(id: string) {
    setSelectedIds(prev => {
      const n = new Set(prev);
      if (n.has(id)) {
        n.delete(id);
      } else {
        n.add(id);
      }
      return n;
    });
  }
  function toggleSelectAll() {
    setSelectedIds(selectedIds.size===rows.length ? new Set() : new Set(rows.map(r=>r.id)));
  }
  function saveColVis(next: Set<ColKey>) {
    setVisibleCols(next);
    localStorage.setItem(COL_VIS_KEY, JSON.stringify(Array.from(next)));
  }

  const selectedFindings = rows.filter(r=>selectedIds.has(r.id));
  const hasSelection = selectedIds.size>0;
  const allSelected = rows.length>0 && selectedIds.size===rows.length;

  // ── actions ────────────────────────────────────────────────────────────────
  type ActionType = 'defer'|'resolve'|'false-positive'|'duplicate'|'delete'|'assign';
  function openAction(t: ActionType) { if (!hasSelection) return; setShowMoreActions(false); setActionError(''); setActionNotice(null); setActionModal(t); }
  function closeModal() {
    setActionModal(null); setActionError('');
    setDeferReason(''); setDeferExpiry(''); setFpJustification(''); setDuplicateOf('');
    setAssignGroupTarget('');
    setAssigneePrincipalId(null);
  }
  function publishActionNotice(message: string, tone: 'info' | 'success' | 'error' = 'success') {
    setActionNotice({ message, tone });
  }
  async function execAll(payload: Record<string,unknown>) {
    const result = await api.bulkUpdateFindingWorkflow({
      findingIds: selectedFindings.map(f => f.id),
      workflowStatus: payload.status as FindingBulkWorkflowRequest['workflowStatus'],
      assignedTo: payload.assignedTo as string | undefined,
      assigneePrincipalId: payload.assigneePrincipalId as string | undefined,
      dueAt: payload.dueAt as string | undefined,
      suppressionReason: payload.suppressionReason as string | undefined,
      suppressedUntil: payload.suppressedUntil as string | undefined,
      exceptionType: payload.exceptionType as FindingBulkWorkflowRequest['exceptionType'],
      actor: payload.actor as string | undefined,
    });
    await Promise.all([
      findingsQuery.refetch(),
      summaryQuery.refetch(),
      distributionsQuery.refetch(),
      backlogHealthQuery.refetch(),
    ]);
    setSelectedIds(new Set());
    return result;
  }
  async function handleResolve()     { setActionLoading(true); try { const count = selectedFindings.length; await execAll({status:'RESOLVED',actor:actor?.principal}); publishActionNotice(`Resolved ${count.toLocaleString()} finding${count === 1 ? '' : 's'}.`); closeModal(); } catch(e){setActionError(String(e));} finally{setActionLoading(false);} }
  async function handleReopen()      { if (!hasSelection) return; setActionLoading(true); try { const count = selectedFindings.length; await execAll({status:'OPEN',actor:actor?.principal}); publishActionNotice(`Reopened ${count.toLocaleString()} finding${count === 1 ? '' : 's'}.`); } catch(e){publishActionNotice(`Could not reopen the selected findings: ${e instanceof Error ? e.message : String(e)}`, 'error');} finally{setActionLoading(false); setShowMoreActions(false);} }
  async function handleDefer()       { setActionLoading(true); try { const count = selectedFindings.length; await execAll({status:'SUPPRESSED',exceptionType:'DEFERRED',suppressionReason:deferReason||'DEFERRED',suppressedUntil:new Date(deferExpiry).toISOString(),actor:actor?.principal}); publishActionNotice(`Deferred ${count.toLocaleString()} finding${count === 1 ? '' : 's'}.`); closeModal(); } catch(e){setActionError(describeExceptionError(e));} finally{setActionLoading(false);} }
  async function handleFalsePos()    { setActionLoading(true); try { const count = selectedFindings.length; await execAll({status:'SUPPRESSED',exceptionType:'FALSE_POSITIVE',suppressionReason:fpJustification.trim(),actor:actor?.principal}); publishActionNotice(`Marked ${count.toLocaleString()} finding${count === 1 ? '' : 's'} as false positive.`); closeModal(); } catch(e){setActionError(describeExceptionError(e));} finally{setActionLoading(false);} }
  async function handleDuplicate()   { setActionLoading(true); try { const count = selectedFindings.length; await execAll({status:'SUPPRESSED',exceptionType:'FALSE_POSITIVE',suppressionReason:`Duplicate${duplicateOf?': '+duplicateOf:''}`,actor:actor?.principal}); publishActionNotice(`Marked ${count.toLocaleString()} finding${count === 1 ? '' : 's'} as duplicate.`); closeModal(); } catch(e){setActionError(describeExceptionError(e));} finally{setActionLoading(false);} }
  // Release 3 F8: a canonical row is assigned to an application principal. The free-text group (legacy) is only
  // offered while every selected finding is still legacy, and the server refuses it per row for a canonical one.
  const selectedCanonicalCount = selectedFindings.filter(f => f.ownership?.authorityState === 'CANONICAL').length;
  const assignAllowsFreeText = selectedCanonicalCount === 0;
  async function handleAssign() {
    setActionLoading(true);
    try {
      const count = selectedFindings.length;
      const group = assignAllowsFreeText ? assignGroupTarget.trim() : '';
      const result = await execAll({
        assigneePrincipalId: assigneePrincipalId ?? undefined,
        assignedTo: group || undefined,
        actor: actor?.principal
      });
      const refused = result?.rejected?.length ?? 0;
      if (refused > 0) {
        publishActionNotice(`${refused.toLocaleString()} finding${refused === 1 ? ' was' : 's were'} not updated: ownership for ${refused === 1 ? 'it is' : 'them is'} managed by team, not free text.`, 'error');
      } else {
        publishActionNotice(`Assigned ${count.toLocaleString()} finding${count === 1 ? '' : 's'}${assigneePrincipalId ? ' to the selected member' : group ? ` to ${group}` : ''}.`);
      }
      closeModal();
    } catch(e){setActionError(String(e));} finally{setActionLoading(false);}
  }
  async function handleDelete() {
    setActionLoading(true);
    try {
      const count = selectedFindings.length;
      await api.bulkDeleteFindings(selectedFindings.map(f => f.id));
      void findingsQuery.refetch();
      void summaryQuery.refetch();
      void distributionsQuery.refetch();
      void backlogHealthQuery.refetch();
      setSelectedIds(new Set());
      publishActionNotice(`Deleted ${count.toLocaleString()} finding${count === 1 ? '' : 's'}.`);
      closeModal();
    } catch(e) { setActionError(String(e)); } finally { setActionLoading(false); }
  }
  function startTicketRun() {
    if (!hasSelection) return;
    setShowMoreActions(false); setActionNotice(null);
    const byCve = new Map<string,Finding[]>();
    for (const f of selectedFindings) { const l=byCve.get(f.vulnerabilityId)??[]; l.push(f); byCve.set(f.vulnerabilityId,l); }
    const targets: CveTicketTarget[] = Array.from(byCve, ([cveId, findings]) => {
      const top = findings.reduce((b,f)=>(SEVERITY_ORDER[f.severity]??5)<(SEVERITY_ORDER[b.severity]??5)?f:b, findings[0]!);
      return {
        cveId,
        componentIds: findings.map(f=>f.componentId),
        base: {
          findingTitle: `${cveId} — Vulnerability Remediation`,
          severity: top.severity, inKev: findings.some(f=>f.inKev), priority: '3',
          // The earliest SLA due date among the selected findings; assignee and notes are not collected here.
          dueDate: findings.map(f=>f.dueAt?.slice(0,10)).filter((d): d is string => !!d).sort()[0],
          affectedAssets: findings.map(f=>({ componentId:f.componentId, assetName:f.assetName, assetIdentifier:f.assetIdentifier, assetType:f.assetType, packageName:f.packageName, packageVersion:f.packageVersion })),
        },
      };
    });
    ticketRun.current = { cves: 0, tickets: 0, failed: 0, total: targets.length };
    setTicketQueue(targets);
  }
  function finishTicketRun() {
    const { cves, tickets, failed, total } = ticketRun.current;
    if (cves === 0) { publishActionNotice(failed > 0 ? `No tickets were created; ${failed.toLocaleString()} failed.` : 'No tickets were created.', failed > 0 ? 'error' : 'info'); return; }
    void findingsQuery.refetch();
    setSelectedIds(new Set());
    publishActionNotice(`Created tickets for ${cves.toLocaleString()} of ${total.toLocaleString()} CVE${total === 1 ? '' : 's'} (${tickets.toLocaleString()} ticket${tickets === 1 ? '' : 's'}${failed > 0 ? `, ${failed.toLocaleString()} failed` : ''}).`, failed > 0 ? 'error' : 'success');
  }
  function advanceTicketQueue() {
    const rest = ticketQueue.slice(1);
    setTicketQueue(rest);
    if (rest.length === 0) finishTicketRun();
  }

  // ── column filter popover ──────────────────────────────────────────────────
  function renderColFilterPopover(colKey: ColKey) {
    if (openColFilter!==colKey) return null;
    const severities = filterValues?.severities ?? ['CRITICAL','HIGH','MEDIUM','LOW','NONE','UNKNOWN'];
    const statuses   = filterValues?.statuses   ?? ['OPEN','RESOLVED','SUPPRESSED','AUTO_CLOSED'];
    const style: React.CSSProperties = {
      position: 'fixed',
      top: filterAnchorPos?.top ?? 100,
      left: filterAnchorPos?.left ?? 200,
    };
    return ReactDOM.createPortal(
      <div className="fpl-col-filter-popover" ref={colFilterRef} style={style}>
        {hasColFilter(colKey) && (
          <div className="fpl-col-filter-clear-row">
            <button type="button" className="fpl-col-filter-clear" onClick={()=>clearColFilter(colKey)}>Clear filter</button>
          </div>
        )}
        {colKey==='severity' && (
          <div className="fpl-col-filter-checks">
            {severities.map(v=>(
              <label key={v} className="fpl-col-filter-check">
                <input type="checkbox" checked={colFilters.severity.includes(v)} onChange={()=>toggleSeverityFilter(v)}/>
                <span className={severityClass(v)} style={{fontSize:11}}>{v}</span>
              </label>
            ))}
          </div>
        )}
        {colKey==='status' && (
          <div className="fpl-col-filter-checks">
            {statuses.map(v=>(
              <label key={v} className="fpl-col-filter-check">
                <input type="checkbox" checked={colFilters.status.includes(v)} onChange={()=>toggleStatusFilter(v)}/>
                <span>{v === 'SUPPRESSED' ? 'Deferred / Suppressed' : v === 'AUTO_CLOSED' ? 'Closed' : fmt(v)}</span>
              </label>
            ))}
          </div>
        )}
        {colKey==='creationSource' && (
          <div className="fpl-col-filter-checks">
            {(['MANUAL','AUTOMATIC'] as const).map(v=>(
              <label key={v} className="fpl-col-filter-check">
                <input type="checkbox" checked={colFilters.creationSource.includes(v)} onChange={()=>toggleCreationSourceFilter(v)}/>
                <span>{v === 'MANUAL' ? 'Manual' : 'Automatic'}</span>
              </label>
            ))}
          </div>
        )}
        {(['findingId','cveId','asset','owner','supportGroup','package','assignedTo','incidentId'] as readonly string[]).includes(colKey) && (
          <input autoFocus className="fpl-col-filter-input"
            placeholder={`Search ${columns.find(c=>c.key===colKey)?.label}…`}
            value={(colFilters as unknown as Record<string,string>)[colKey] ?? ''}
            onChange={e=>setColFilter(colKey as 'findingId'|'cveId'|'asset'|'owner'|'supportGroup'|'package'|'assignedTo'|'incidentId', e.target.value)}
          />
        )}
        {colKey==='risk' && (
          <input autoFocus type="number" min={0} max={10} step={0.1} className="fpl-col-filter-input"
            placeholder="Min risk score" value={colFilters.risk} onChange={e=>setColFilter('risk',e.target.value)}/>
        )}
        {colKey==='dueDate' && (
          <div className="fpl-col-filter-checks">
            {([['overdue','Overdue'],['due-soon','Due in 7 days'],['on-track','On Track'],['no-sla','No SLA']] as [DueDateBand,string][]).map(([band,label])=>(
              <label key={band!} className="fpl-col-filter-check">
                <input type="radio" name="dueband" checked={dueDateBand===band} onChange={()=>{setDueDateBand(dueDateBand===band?null:band);setPage(0);}}/>
                <span>{label}</span>
              </label>
            ))}
          </div>
        )}
      </div>,
      document.body
    );
  }

  // ── col header ─────────────────────────────────────────────────────────────
  // A render function, not a component declared here: a new component type on every render
  // would remount the header and its open popover, dropping clicks and keyboard focus.
  function renderColHeader(colKey: ColKey, label: string) {
    const active = hasColFilter(colKey);
    return (
      <th key={colKey} className={`fpl-th${active?' fpl-th--filtered':''}`}>
        <div className="fpl-th-inner">
          <span className="fpl-th-label">{label}</span>
          {colKey === 'priority' && (
            <span className="fpl-th-info" title="Scout AI-computed priority score (0\u201310) based on exploitability, SLA proximity, EOL risk, and blast radius">&#9432;</span>
          )}
          {!(canonicalFindingOwnership && colKey === 'supportGroup') && (
          <button className="fpl-filter-btn" title={`Filter ${label}`}
            onClick={e=>{
              e.stopPropagation();
              const rect = e.currentTarget.getBoundingClientRect();
              setOpenColFilter(p=>{
                if (p===colKey) { setFilterAnchorPos(null); return null; }
                setFilterAnchorPos({ top: rect.bottom + 4, left: Math.min(rect.left, window.innerWidth - 280) });
                return colKey;
              });
              setShowColVis(false);
            }}>
            <svg viewBox="0 0 12 12" width="11" height="11" fill={active?'var(--dp-accent)':'currentColor'} aria-hidden>
              <path d="M1 2h10l-4 5v3l-2-1V7z"/>
            </svg>
          </button>
          )}
        </div>
        {renderColFilterPopover(colKey)}
      </th>
    );
  }

  // ── cell renderer ──────────────────────────────────────────────────────────
  function renderCell(row: Finding, key: ColKey): React.ReactNode {
    const now = Date.now();
    if (key==='findingId') return (
      <>
        <Link to={pathForFindingDetail(row.displayId||row.id)} state={{finding:row}} className="finding-id-link mono">
          {row.displayId||row.id}
        </Link>
        {row.findingKind === 'CRYPTO' && <> <span className="status-badge status-badge--cbom" title="Cryptographic finding from a CBOM">Crypto</span></>}
      </>
    );
    // A crypto finding carries its rule id here; there is no CVE record to open.
    if (key==='cveId' && row.findingKind === 'CRYPTO') return <span className="mono fpl-cve-text">{row.vulnerabilityId || '—'}</span>;
    if (key==='cveId') return row.vulnerabilityId
      ? <Link to={pathForVulnRepoView('org-cves', row.vulnerabilityId)} className="fpl-cve-link">{row.vulnerabilityId}</Link>
      : <span className="mono fpl-cve-text">—</span>;
    if (key==='asset') return <div><div className="fpl-cell-main">{row.assetName}</div><div className="fpl-cell-sub">{fmt(row.assetType)}</div></div>;
    if (key==='owner') return (
      <div>
        <div className="fpl-cell-main">{ownershipDisplayName(row)}</div>
        <div className="fpl-cell-sub">
          {row.ownership?.authorityState === 'LEGACY_PENDING_MIGRATION' ? 'Pending migration'
            : row.ownership?.sourceSystem ? fmt(row.ownership.sourceSystem) : 'No ownership source'}
        </div>
      </div>
    );
    if (key==='ownershipStatus') {
      const status = findingOwnershipStatus(row.ownership);
      return <span className={status.className}>{status.label}</span>;
    }
    if (key==='supportGroup') return ownershipSupportGroup(row)
      ? <span className="fpl-assigned">{ownershipSupportGroup(row)}</span>
      : <span className="fpl-empty">—</span>;
    if (key==='package') return <div><div className="fpl-cell-main">{row.packageName}</div><div className="fpl-cell-sub mono">{row.packageVersion}</div></div>;
    if (key==='severity') return <span className={severityClass(row.severity)}>{row.severity}</span>;
    if (key==='status') return <span className={statusClass(row.status)}>{statusLabel(row)}</span>;
    if (key==='creationSource') return <span className="fpl-assigned">{row.creationSource === 'MANUAL' ? 'Manual' : 'Automatic'}</span>;
    if (key==='risk') {
      const riskScore = Number(row.riskScore);
      return <span className="fpl-risk">{Number.isFinite(riskScore) ? riskScore.toFixed(1) : '—'}</span>;
    }
    if (key==='priority') {
      const p = computeFindingPriorityScore(row, policyQuery.data);
      const cls = `risk-score-badge risk-score-badge--${riskScoreLabel(p.score).toLowerCase()}`;
      return (
        <span className={cls} title={p.topReasons.join(' · ')}>
          {p.score.toFixed(1)}
        </span>
      );
    }
    if (key==='ownerGroup') return row.ownerGroup ? <span className="fpl-assigned">{row.ownerGroup}</span> : <span className="fpl-empty">—</span>;
    if (key==='assignedTo') return row.assignedTo ? <span className="fpl-assigned">{row.assignedTo}</span> : <span className="fpl-empty">—</span>;
    if (key==='dueDate') {
      if (!row.dueAt) return <span className="fpl-empty">—</span>;
      const overdue = row.status==='OPEN' && new Date(row.dueAt).getTime()<now;
      return <span className={overdue?'fpl-overdue':'fpl-date'}>{new Date(row.dueAt).toLocaleDateString()}</span>;
    }
    if (key==='incidentId') return row.incidentId ? <span className="mono fpl-incident-id">{row.incidentId}</span> : <span className="fpl-empty">—</span>;
    if (key==='incidentStatus') return row.incidentStatus ? <span className="fpl-inc-status">{row.incidentStatus}</span> : <span className="fpl-empty">—</span>;
    if (key==='suppressionRule') return row.suppressedByRuleName
      ? <span style={{ fontSize: '0.78rem', color: 'var(--dp-medium)', fontWeight: 500 }}>{row.suppressedByRuleName}</span>
      : <span className="fpl-empty">—</span>;
    if (key==='firstObserved') return row.firstObservedAt ? <span className="fpl-date">{new Date(row.firstObservedAt).toLocaleDateString()}</span> : <span className="fpl-empty">—</span>;
    if (key==='lastObserved') return row.lastObservedAt ? <span className="fpl-date">{new Date(row.lastObservedAt).toLocaleDateString()}</span> : <span className="fpl-empty">—</span>;
    return null;
  }

  const visColDefs = columns.filter(c=>c.alwaysVisible||visibleCols.has(c.key));

  // ── modal ──────────────────────────────────────────────────────────────────
  function renderModal() {
    if (!actionModal) return null;
    const n = selectedIds.size;
    const TITLES: Record<ActionType,string> = {
      'defer':'Defer Findings',
      'resolve':`Resolve ${n} Finding${n!==1?'s':''}`,
      'false-positive':'Mark as False Positive',
      'assign':`Assign ${n} Finding${n!==1?'s':''}`,
      'duplicate':'Mark as Duplicate',
      'delete':`Delete ${n} Finding${n!==1?'s':''}`,
    };
    return (
      <Dialog isOpen labelledBy="fpl-action-title" onClose={closeModal} busy={actionLoading}
        busyMessage="Updating the selected findings… this dialog can be closed when the request finishes."
        className="fd3-modal fpl-action-modal">
          <div className="fd3-modal-header">
            <span id="fpl-action-title">{TITLES[actionModal]}</span>
            <button type="button" className="fd3-modal-close" aria-label="Close" onClick={closeModal} disabled={actionLoading}>✕</button>
          </div>
          <div className="fd3-modal-body">
            {actionError && <div className="notice error" role="alert" style={{marginBottom:12}}>{actionError}</div>}
            {actionModal==='defer' && (
              <div className="fpl-form">
                <p className="fpl-form-desc">Suppress {n} finding(s) until a specified date.</p>
                <div className="fpl-form-row"><label htmlFor="fpl-defer-reason">Reason</label>
                  <select id="fpl-defer-reason" value={deferReason} onChange={e=>setDeferReason(e.target.value)} className="fpl-form-select">
                    <option value="">Select reason…</option>
                    <option value="RISK_ACCEPTED">Risk Accepted</option>
                    <option value="COMPENSATING_CONTROL">Compensating Control</option>
                    <option value="PENDING_PATCH">Pending Patch</option>
                    <option value="DEFERRED">Deferred</option>
                  </select>
                </div>
                <div className="fpl-form-row"><label htmlFor="fpl-defer-expiry">Expires</label><input id="fpl-defer-expiry" type="date" className="fpl-form-input" value={deferExpiry} onChange={e=>setDeferExpiry(e.target.value)}/></div>
              </div>
            )}
            {actionModal==='resolve' && <p className="fpl-form-desc">Mark <strong>{n}</strong> finding(s) as resolved.</p>}
            {actionModal==='false-positive' && (
              <div className="fpl-form">
                <p className="fpl-form-desc">Suppress <strong>{n}</strong> finding(s) as false positives.</p>
                <div className="fpl-form-row"><label htmlFor="fpl-fp-justification">Justification</label><textarea id="fpl-fp-justification" className="fpl-form-textarea" rows={3} value={fpJustification} onChange={e=>setFpJustification(e.target.value)} placeholder="Why is this a false positive?"/></div>
              </div>
            )}
            {actionModal==='duplicate' && (
              <div className="fpl-form">
                <p className="fpl-form-desc">Mark <strong>{n}</strong> finding(s) as duplicate.</p>
                <div className="fpl-form-row"><label htmlFor="fpl-duplicate-of">Duplicate Of</label><input id="fpl-duplicate-of" className="fpl-form-input mono" value={duplicateOf} onChange={e=>setDuplicateOf(e.target.value)} placeholder="Finding ID or Incident ID"/></div>
              </div>
            )}
            {actionModal==='assign' && (
              <div className="fpl-form">
                <p className="fpl-form-desc">Assign <strong>{n}</strong> finding{n!==1?'s':''} to a member of this workspace.</p>
                <ApplicationPrincipalPicker label="Assignee" value={assigneePrincipalId} onChange={setAssigneePrincipalId} clearable={false}
                  unclearableHint="Choose the member to assign." />
                {assignAllowsFreeText ? (
                  <div className="fpl-form-row">
                    <label htmlFor="fpl-assign-group">Assignment Group</label>
                    <input id="fpl-assign-group" className="fpl-form-input" value={assignGroupTarget}
                      onChange={e=>setAssignGroupTarget(e.target.value)} placeholder="Enter group name"/>
                  </div>
                ) : (
                  <p className="panel-caption">Owner teams come from ownership, so there is no free-text group for these findings.</p>
                )}
              </div>
            )}
            {actionModal==='delete' && (
              <div className="fpl-form">
                <p className="fpl-form-desc" style={{color:'var(--dp-critical)'}}>
                  Permanently delete <strong>{n}</strong> finding{n!==1?'s':''} and all related data (comments, events)?
                  <br/><strong>This cannot be undone.</strong>
                </p>
              </div>
            )}
          </div>
          <div className="fd3-modal-footer">
            <button type="button" className="btn btn-secondary" onClick={closeModal} disabled={actionLoading}>Cancel</button>
            {actionModal==='delete'
              ? <button className="btn btn-danger" disabled={actionLoading} onClick={()=>void handleDelete()}
                  style={{background:'#ef4444',color:'#fff',borderColor:'#ef4444'}}>
                  {actionLoading ? 'Deleting…' : `Delete ${n} Finding${n!==1?'s':''}`}
                </button>
              : <button className="btn btn-primary" disabled={actionLoading || (actionModal==='defer' && !deferExpiry) || (actionModal==='false-positive' && !fpJustification.trim()) || (actionModal==='assign' && !assigneePrincipalId && !(assignAllowsFreeText && assignGroupTarget.trim()))}
                  onClick={()=>{
                    if (actionModal==='defer') void handleDefer();
                    else if (actionModal==='resolve') void handleResolve();
                    else if (actionModal==='false-positive') void handleFalsePos();
                    else if (actionModal==='duplicate') void handleDuplicate();
                    else if (actionModal==='assign') void handleAssign();
                  }}>
                  {actionLoading ? 'Working…' : actionModal==='defer' ? 'Defer' : actionModal==='resolve' ? 'Resolve' : actionModal==='false-positive' ? 'Mark False Positive' : actionModal==='assign' ? 'Assign' : 'Mark Duplicate'}
                </button>
            }
          </div>
      </Dialog>
    );
  }

  function renderQueueDialog() {
    if (!queueDialogMode) return null;
    return (
      <Dialog isOpen labelledBy="fpl-queue-title" onClose={closeQueueDialog} busy={queueActionLoading}
        busyMessage="Saving the queue… this dialog can be closed when the request finishes." className="fd3-modal fpl-queue-modal">
          <div className="fd3-modal-header">
            <span id="fpl-queue-title">{queueDialogMode === 'create' ? 'Save Current View' : 'Edit Saved Queue'}</span>
            <button type="button" className="fd3-modal-close" aria-label="Close" onClick={closeQueueDialog} disabled={queueActionLoading}>✕</button>
          </div>
          <div className="fd3-modal-body">
            {queueActionError && <div className="notice error" role="alert" style={{marginBottom:12}}>{queueActionError}</div>}
            <div className="fpl-form">
              <div className="fpl-form-row">
                <label htmlFor="fpl-queue-name">Title</label>
                <input id="fpl-queue-name" className="fpl-form-input" value={queueTitle} onChange={e=>setQueueTitle(e.target.value)} placeholder="Queue title"/>
              </div>
              <div className="fpl-form-row">
                <label htmlFor="fpl-queue-description">Description</label>
                <textarea id="fpl-queue-description" className="fpl-form-textarea" rows={3} value={queueDescription} onChange={e=>setQueueDescription(e.target.value)} placeholder="Optional description"/>
              </div>
              <label className="fpl-col-filter-check" style={{marginTop:8}}>
                <input type="checkbox" checked={queueSetAsDefault} onChange={e=>setQueueSetAsDefault(e.target.checked)} />
                <span>Set as my default queue</span>
              </label>
              <div className="fpl-form-info">
                Saving the current workspace scope plus any active narrowing filters.
              </div>
            </div>
          </div>
          <div className="fd3-modal-footer">
            <button className="btn btn-secondary" onClick={closeQueueDialog} disabled={queueActionLoading}>Cancel</button>
            <button className="btn btn-primary" onClick={()=>void saveQueue()} disabled={queueActionLoading || queueTitle.trim().length === 0}>
              {queueActionLoading ? 'Saving…' : queueDialogMode === 'create' ? 'Save Queue' : 'Save Changes'}
            </button>
          </div>
      </Dialog>
    );
  }

  // ── render ─────────────────────────────────────────────────────────────────

  return (
    <div className="fpl-root">
      <PageFreshnessStatus
        updatedAt={latestDataUpdate}
        isRefreshing={refreshingResults}
        refreshLabel="Refreshing findings while keeping current results visible…"
      />
      {actionNotice && (
        <div className={`notice${actionNotice.tone === 'success' ? ' success' : actionNotice.tone === 'error' ? ' error' : ''}`} style={{ marginBottom: 12 }} role={actionNotice.tone === 'error' ? 'alert' : 'status'}>
          {actionNotice.message}
        </div>
      )}
      {queueActionError && (
        <div className="notice error" style={{ marginBottom: 12 }}>
          {queueActionError}
        </div>
      )}
      {/* ── toolbar ────────────────────────────────────────────────────── */}
      <div className="fpl-toolbar">
        <div className="fpl-toolbar-left">
          <MultiGroupBy options={GROUP_OPTIONS} value={groupBy} onChange={setGroupBy}
            label="GROUP BY" placeholder="None" allowEmptyPrimary emptyPrimaryLabel="None" showSelectorsByDefault={false}/>

          {canonicalFindingOwnership && (
            <div className="fpl-owner-filters">
              <label>
                <span>Owner team</span>
                <select value={ownerTeamFilter} onChange={e=>{ setOwnerTeamFilter(e.target.value); setPage(0); }} disabled={ownerTeamsQuery.isPending}>
                  <option value="">Any team</option>
                  {ownerTeams.map(team => <option key={team.id} value={team.id}>{team.name}</option>)}
                </select>
              </label>
              <label>
                <span>Ownership</span>
                <select value={ownershipStatusFilter} onChange={e=>{ setOwnershipStatusFilter(e.target.value as '' | 'OWNED' | 'UNOWNED' | 'CONFLICT'); setPage(0); }}>
                  <option value="">Any status</option>
                  <option value="OWNED">Owned</option>
                  <option value="UNOWNED">Unowned</option>
                  <option value="CONFLICT">Conflict</option>
                </select>
              </label>
            </div>
          )}

          <div className="fpl-owner-filters" role="group" aria-label="Exception filters">
            <label>
              <span>Exception type</span>
              <select value={exceptionTypeFilter} onChange={e=>{ setExceptionTypeFilter(e.target.value as '' | ExceptionType); setPage(0); }}>
                <option value="">Any type</option>
                <option value="DEFERRED">Deferred</option>
                <option value="FALSE_POSITIVE">False positive</option>
                <option value="ACCEPTED_RISK">Accepted risk</option>
              </select>
            </label>
            <label>
              <span>Exception state</span>
              <select value={exceptionStateFilter} onChange={e=>{ setExceptionStateFilter(e.target.value as '' | ExceptionState); setPage(0); }}>
                <option value="">Any state</option>
                <option value="ACTIVE">Active</option>
                <option value="EXPIRED">Expired</option>
                <option value="REQUESTED">Requested</option>
              </select>
            </label>
            {canMutateFindings && (
              <label>
                <span>Suppression rule</span>
                <select value={suppressionRuleFilter} onChange={e=>{ setSuppressionRuleFilter(e.target.value); setPage(0); }}>
                  <option value="">Any rule</option>
                  {suppressionRules.map(rule => <option key={rule.id} value={rule.id}>{rule.name}</option>)}
                </select>
              </label>
            )}
            <label>
              <input type="checkbox" checked={expiringSoonFilter} onChange={e=>{ setExpiringSoonFilter(e.target.checked); setPage(0); }} />
              <span>Expiring within {DEFAULT_EXPIRING_SOON_DAYS} days</span>
            </label>
          </div>

          <ActiveFilterChips filters={activeChips} onClearAll={clearAllFilters} />
        </div>
        <div className="fpl-toolbar-right">
          {queueActionTarget && (
            <>
              <button type="button" className="btn btn-secondary" onClick={() => openEditQueueDialog(queueActionTarget)}>
                Edit Queue
              </button>
              <button type="button" className="btn btn-secondary" onClick={() => void duplicateQueue(queueActionTarget)}>
                Duplicate Queue
              </button>
              {!queueActionTarget.isDefault && (
                <button type="button" className="btn btn-secondary" onClick={() => void setDefaultQueue(queueActionTarget)}>
                  Set Default
                </button>
              )}
              <button type="button" className="btn btn-secondary" onClick={() => void deleteQueue(queueActionTarget)}>
                Delete Queue
              </button>
            </>
          )}
          <button type="button" className="btn btn-secondary" onClick={openCreateQueueDialog}>
            Save Current View
          </button>
        </div>
      </div>

      <FindingsSummaryWidgets
        colFilters={colFilters}
        dueDateBand={dueDateBand}
        severityCounts={severityCounts}
        statusCounts={statusCounts}
        assetCounts={assetCounts}
        dueDateCounts={dueDateCounts}
        summary={summaryQuery.data}
        summaryState={sourceState(summaryQuery)}
        distributionsState={sourceState(distributionsQuery)}
        backlogState={sourceState(backlogHealthQuery)}
        onRetrySummary={() => void summaryQuery.refetch()}
        onRetryDistributions={() => void distributionsQuery.refetch()}
        onRetryBacklog={() => void backlogHealthQuery.refetch()}
        severityColors={SEV_COLORS}
        statusColors={STATUS_COLORS}
        formatLabel={fmt}
        onFilterBySeverity={filterBySeverity}
        onFilterByStatus={filterByStatus}
        onFilterByAsset={filterByAsset}
        onFilterByDueBand={filterByDueBand}
        onCriticalOpenClick={() => { setColFilters((p) => ({ ...p, severity: ['CRITICAL'], status: ['OPEN'] })); setDueDateBand(null); setPage(0); }}
        onUnassignedClick={() => { clearAllFilters(); setColFilters({ ...DEFAULT_COL_FILTERS, status: ['OPEN'] }); setUnassignedOnly(true); }}
        onWithIncidentsClick={() => { clearAllFilters(); setIncidentLinked(true); }}
      />

      {/* ── group breakdown ──────────────────────────────────────────────── */}
      {groupCards.length>0 && (
        <div className="fpl-group-row">
          {groupCards.map(g=>(
            <div className="fpl-group-card" key={g.key}>
              <div className="fpl-group-title">{g.label}</div>
              {g.items.map(({ key: v, count: c })=>(
                <button type="button" className="fpl-group-item" key={v}
                  aria-pressed={groupFilter?.field === g.key && groupFilter.value === v}
                  onClick={() => { clearAllFilters(); setGroupFilter({ field: g.key, value: v }); }}>
                  <span>{v}</span><strong>{c}</strong>
                </button>
              ))}
            </div>
          ))}
        </div>
      )}

      {/* ── list controls bar ────────────────────────────────────────────── */}
      <div className="fpl-list-bar">
        <div className="fpl-list-bar-left">
          {/* Resolve — primary standalone action */}
          <button className={`fpl-action-btn fpl-action-btn--resolve${!hasSelection || !canMutateFindings?' fpl-action-btn--disabled':''}`}
            onClick={()=>openAction('resolve')} disabled={!hasSelection || !canMutateFindings}>Resolve</button>

          {/* More actions "..." dropdown */}
          <div className="fpl-more-wrap" ref={moreActionsRef}>
            <button type="button" className={`fpl-more-btn${showMoreActions?' fpl-more-btn--open':''}`}
              onClick={()=>setShowMoreActions(p=>!p)} title="More actions" aria-label="More actions" aria-expanded={showMoreActions}>
              <span className="fpl-more-dots">•••</span>
            </button>
            {showMoreActions && (
              <div className="fpl-more-menu">
                <button className="fpl-more-item" onClick={startTicketRun} disabled={!hasSelection || !canMutateFindings}>+ Create Incident</button>
                <button className="fpl-more-item" onClick={()=>openAction('defer')} disabled={!hasSelection || !canMutateFindings}>Defer</button>
                <button className="fpl-more-item" onClick={()=>openAction('false-positive')} disabled={!hasSelection || !canMutateFindings}>False Positive</button>
                <button className="fpl-more-item" onClick={()=>openAction('duplicate')} disabled={!hasSelection || !canMutateFindings}>Duplicate</button>
                <button className="fpl-more-item" onClick={()=>openAction('assign')} disabled={!hasSelection || !canMutateFindings}>Assign to…</button>
                <div className="fpl-more-sep"/>
                <button className="fpl-more-item" onClick={()=>void handleReopen()} disabled={!hasSelection || !canMutateFindings}>Re-open</button>
                <div className="fpl-more-sep"/>
                <button className="fpl-more-item fpl-more-item--danger" onClick={()=>openAction('delete')} disabled={!hasSelection || !canMutateFindings}
                  style={{color:'#ef4444'}}>Delete</button>
              </div>
            )}
          </div>

          {findingsQuery.data && (
            <ResultScope
              offset={page * PAGE_SIZE}
              count={allRows.length}
              total={totalItems}
              noun="finding"
              filtered={activeChips.length > 0}
              selectedCount={selectedIds.size}
            />
          )}
        </div>

        <div className="fpl-list-bar-right">
          {/* Column visibility — gear icon */}
          <div className="fpl-colvis-wrap" ref={colVisRef}>
            <button type="button" className={`fpl-colvis-btn${showColVis?' fpl-colvis-btn--open':''}`}
              onClick={()=>{setShowColVis(p=>!p);setOpenColFilter(null);}} title="Column settings" aria-label="Column settings" aria-expanded={showColVis}>
              <svg viewBox="0 0 20 20" width="15" height="15" fill="currentColor" aria-hidden>
                <path fillRule="evenodd" d="M11.49 3.17c-.38-1.56-2.6-1.56-2.98 0a1.532 1.532 0 01-2.286.948c-1.372-.836-2.942.734-2.106 2.106.54.886.061 2.042-.947 2.287-1.561.379-1.561 2.6 0 2.978a1.532 1.532 0 01.947 2.287c-.836 1.372.734 2.942 2.106 2.106a1.532 1.532 0 012.287.947c.379 1.561 2.6 1.561 2.978 0a1.533 1.533 0 012.287-.947c1.372.836 2.942-.734 2.106-2.106a1.533 1.533 0 01.947-2.287c1.561-.379 1.561-2.6 0-2.978a1.532 1.532 0 01-.947-2.287c.836-1.372-.734-2.942-2.106-2.106a1.532 1.532 0 01-2.287-.947zM10 13a3 3 0 100-6 3 3 0 000 6z" clipRule="evenodd"/>
              </svg>
            </button>
            {showColVis && (
              <div className="fpl-colvis-popover fpl-colvis-popover--right" role="group" aria-label="Visible columns"
                onKeyDown={e=>{ if (e.key==='Escape') { setShowColVis(false); (colVisRef.current?.querySelector('.fpl-colvis-btn') as HTMLButtonElement | null)?.focus(); } }}>
                <div className="fpl-colvis-header"><span>VISIBLE COLUMNS</span><button className="fpl-col-filter-clear" onClick={()=>saveColVis(new Set(DEFAULT_VISIBLE))}>Reset</button></div>
                {columns.filter(c=>!c.alwaysVisible).map(c=>(
                  <label key={c.key} className="fpl-colvis-item">
                    <input type="checkbox" checked={visibleCols.has(c.key)} onChange={()=>{
                      const n = new Set(visibleCols);
                      if (n.has(c.key)) {
                        n.delete(c.key);
                      } else {
                        n.add(c.key);
                      }
                      saveColVis(n);
                    }}/>
                    <span>{c.label}</span>
                  </label>
                ))}
              </div>
            )}
          </div>

        </div>
      </div>

      {/* ── main table ───────────────────────────────────────────────────── */}
      <div className="fpl-table-wrap">
        {findingsQuery.isError && findingsQuery.data ? (
          <div className="notice warning async-section-notice" role="status" style={{ marginBottom: 12 }}>
            <span>Findings could not be refreshed. Showing the last loaded results.</span>
            <button type="button" className="btn btn-sm" disabled={findingsQuery.isFetching} onClick={() => void findingsQuery.refetch()}>Retry</button>
          </div>
        ) : null}
        {refreshingResults && rows.length > 0 ? (
          <div className="notice" role="status" style={{ marginBottom: 12 }}>
            Updating results for the active filters. Current rows stay visible until the refresh completes.
          </div>
        ) : null}

        <div className="fpl-table-scroll">
          <table className="fpl-table">
            <thead>
              <tr>
                <th className="fpl-th fpl-th--check">
                  <input type="checkbox" checked={allSelected}
                    ref={el=>{if(el) el.indeterminate=selectedIds.size>0&&!allSelected;}}
                    onChange={toggleSelectAll} aria-label="Select all"/>
                </th>
                {visColDefs.map(c=>renderColHeader(c.key, c.label))}
              </tr>
            </thead>
            <tbody>
              {findingsQuery.isError && !findingsQuery.data ? (
                <tr><td colSpan={visColDefs.length+1} className="fpl-empty-row">
                  <div className="notice error async-section-notice" role="alert">
                    <span>Findings could not be loaded{findingsQuery.error instanceof Error ? `: ${findingsQuery.error.message}` : '.'}</span>
                    <button type="button" className="btn btn-sm" disabled={findingsQuery.isFetching} onClick={() => void findingsQuery.refetch()}>
                      {findingsQuery.isFetching ? 'Retrying…' : 'Retry'}
                    </button>
                  </div>
                </td></tr>
              ) : !findingsQuery.data ? (
                <tr><td colSpan={visColDefs.length+1} className="fpl-loading-row" role="status">Loading findings…</td></tr>
              ) : rows.length===0 ? (
                <tr><td colSpan={visColDefs.length+1} className="fpl-empty-row">
                  {totalItems === 0 && activeChips.length === 0 ? (
                    <div className="empty-state-inline">
                      <strong>No findings yet</strong>
                      <p>Findings are generated when ingested vulnerabilities are correlated with your software inventory.</p>
                      <Link to={pathForConnectView('sources')} className="btn btn-secondary btn-inline">Configure Sources</Link>
                    </div>
                  ) : (
                    <>
                      <span role="status">No findings matched the current filters.</span>{' '}
                      {activeChips.length>0 && <button type="button" className="fpl-link-btn" onClick={clearAllFilters}>Clear filters</button>}
                    </>
                  )}
                </td></tr>
              ) : rows.map(row=>(
                <tr key={row.id} className={`fpl-tr${selectedIds.has(row.id)?' fpl-tr--selected':''}`} onClick={()=>toggleSelect(row.id)}>
                  <td className="fpl-td fpl-td--check" onClick={e=>e.stopPropagation()}>
                    <input type="checkbox" checked={selectedIds.has(row.id)} onChange={()=>toggleSelect(row.id)} aria-label="Select row"/>
                  </td>
                  {visColDefs.map(c=>(
                    <td key={c.key} className="fpl-td"
                      onClick={c.key==='findingId'||c.key==='cveId'?e=>e.stopPropagation():undefined}>
                      {renderCell(row,c.key)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {findingsQuery.data && rows.length < allRows.length ? (
          <p className="queue-result-scope">
            {rows.length.toLocaleString()} of {allRows.length.toLocaleString()} rows on this page match the column filters.
          </p>
        ) : null}
        <Pager
          page={page}
          totalPages={findingsQuery.data ? totalPages : null}
          hasNext={!!nextCursor}
          disabled={loading}
          label="Findings pages"
          onPrevious={() => setPage(p => Math.max(0, p - 1))}
          onNext={() => {
            if (!nextCursor) return;
            setPageCursors((prev) => {
              if (prev[page + 1] === nextCursor) {
                return prev;
              }
              const next = prev.slice(0, page + 1);
              next.push(nextCursor);
              return next;
            });
            setPage(p => p + 1);
          }}
        />
      </div>

      {renderModal()}
      {ticketQueue[0] && (
        <CveTicketRoutingDialog key={ticketQueue[0].cveId} target={ticketQueue[0]} open onClose={advanceTicketQueue}
          onCreated={(tickets)=>{
            const made = countCreatedTickets(tickets);
            ticketRun.current.tickets += made; ticketRun.current.failed += tickets.length - made;
            if (made > 0) ticketRun.current.cves += 1;
          }}/>
      )}
      {renderQueueDialog()}
    </div>
  );
}
