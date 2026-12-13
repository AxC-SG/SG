import type { ActorContext } from './types';

function isPlatformScopeOnly(actor: ActorContext | null): boolean {
  return hasRole(actor, 'PLATFORM_OWNER') && !!actor?.platformScope;
}

export function hasRole(actor: ActorContext | null, role: string): boolean {
  const normalized = normalizeRole(role);
  return (actor?.roles ?? []).some((candidate) => normalizeRole(candidate) === normalized);
}

export function hasAnyRole(actor: ActorContext | null, roles: string[]): boolean {
  return roles.some((role) => hasRole(actor, role));
}

export function canManageTenant(actor: ActorContext | null): boolean {
  return hasRole(actor, 'TENANT_ADMIN');
}

export function canAccessPlatformConsole(actor: ActorContext | null): boolean {
  return hasRole(actor, 'PLATFORM_OWNER');
}

export function canManageUsers(actor: ActorContext | null): boolean {
  return hasRole(actor, 'TENANT_ADMIN');
}

export function canManageServiceAccounts(actor: ActorContext | null): boolean {
  return hasRole(actor, 'TENANT_ADMIN');
}

export function canExportAudit(actor: ActorContext | null): boolean {
  return hasAnyRole(actor, ['TENANT_ADMIN', 'READ_ONLY_AUDITOR']);
}

export function canManageInventorySources(actor: ActorContext | null): boolean {
  return hasAnyRole(actor, ['TENANT_ADMIN', 'INVENTORY_ADMIN']);
}

export function canManageRiskPolicy(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasAnyRole(actor, ['PLATFORM_OWNER', 'TENANT_ADMIN']);
}

export function canRunSecurityWorkflow(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasAnyRole(actor, ['PLATFORM_OWNER', 'TENANT_ADMIN', 'SECURITY_ANALYST']);
}

/** MVP §5: overriding external ticket routing (with a reason). A platform owner creates tickets on derived routing only. */
export function canOverrideTicketRouting(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasAnyRole(actor, ['TENANT_ADMIN', 'INVENTORY_ADMIN', 'SECURITY_ANALYST']);
}

export function canRefreshTenantExposure(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasAnyRole(actor, ['PLATFORM_OWNER', 'TENANT_ADMIN', 'SECURITY_ANALYST']);
}

export function canManageSourceFilters(actor: ActorContext | null): boolean {
  return hasRole(actor, 'PLATFORM_OWNER')
    || (!isPlatformScopeOnly(actor) && hasAnyRole(actor, ['TENANT_ADMIN', 'SECURITY_ANALYST']));
}

export function canViewReadOnly(actor: ActorContext | null): boolean {
  return actor != null && actor.roles.length > 0 && !isPlatformScopeOnly(actor);
}

function normalizeRole(role: string): string {
  return role.replace(/^ROLE_/, '').trim().toUpperCase().replace(/[-\s]+/g, '_');
}

/** Create and edit workarounds and compensating controls (mirrors the backend @PreAuthorize). */
export function canManageFixControls(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasAnyRole(actor, ['TENANT_ADMIN', 'SECURITY_ANALYST']);
}

/** Approve or retire a control; the backend also refuses the proposer's own approval. */
export function canApproveFixControls(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasRole(actor, 'TENANT_ADMIN');
}

/** Create or preview tickets, including routed and overridden ones (mirrors the backend ticket authorization). */
export function canCreateTickets(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasAnyRole(actor, ['PLATFORM_OWNER', 'TENANT_ADMIN', 'SECURITY_ANALYST']);
}

/** Preview and launch a remediation campaign (mirrors the backend: PLATFORM_OWNER, TENANT_ADMIN, SECURITY_ANALYST). */
export function canLaunchCampaigns(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasAnyRole(actor, ['PLATFORM_OWNER', 'TENANT_ADMIN', 'SECURITY_ANALYST']);
}

/** Add a custom (non-owner) campaign recipient; the server needs TENANT_ADMIN or SECURITY_ANALYST. */
export function canAddCustomCampaignRecipient(actor: ActorContext | null): boolean {
  return !isPlatformScopeOnly(actor) && hasAnyRole(actor, ['TENANT_ADMIN', 'SECURITY_ANALYST']);
}
