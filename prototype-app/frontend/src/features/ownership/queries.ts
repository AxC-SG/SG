import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '../../api/client';
import type {
  CloudOwnershipSettingsRequest,
  CloudOwnershipSource,
  DirectoryPersonCreate,
  IdentitySource,
  IdentitySourceConnectionTest,
  IdentitySourcePreview,
  IdentitySourceRequest,
  IdentitySourceSyncRequest,
  OwnershipAuthorityState,
  OwnershipCoverageConsumer,
  OwnershipSwitchDomain,
  OwnershipTeamRequest
} from './types';

// One key root so a write can refresh everything it may affect (teams feed review items and coverage).
export const ownershipKeys = {
  all: ['ownership'] as const,
  coverage: (consumer: OwnershipCoverageConsumer, subjectType = '', findingKind = '') =>
    ['ownership', 'coverage', consumer, subjectType, findingKind] as const,
  exceptionsByTeam: ['ownership', 'exceptions-by-team'] as const,
  teams: (q: string, status: string) => ['ownership', 'teams', q, status] as const,
  aliases: (teamId: string) => ['ownership', 'aliases', teamId] as const,
  people: (q: string) => ['ownership', 'people', q] as const,
  groups: (q: string) => ['ownership', 'groups', q] as const,
  members: (groupId: string) => ['ownership', 'members', groupId] as const,
  review: (state: string, type: string) => ['ownership', 'review', state, type] as const,
  encryption: ['ownership', 'encryption'] as const,
  identitySources: ['ownership', 'identity-sources'] as const,
  cloudSources: ['ownership', 'cloud-sources'] as const,
  awsOrganizationsRole: ['ownership', 'cloud-sources', 'aws-organizations-role'] as const,
  mappingGroups: (q: string) => ['ownership', 'group-mappings', q] as const,
  qualification: (domain: OwnershipSwitchDomain) => ['ownership', 'qualification', domain] as const
};

/** Shortest people/group search the server accepts (DirectoryService MIN_PREFIX). */
export const DIRECTORY_MIN_QUERY = 2;

export function useOwnershipCoverageQuery(consumer: OwnershipCoverageConsumer, segment: { subjectType?: string; findingKind?: string } = {}) {
  return useQuery({
    queryKey: ownershipKeys.coverage(consumer, segment.subjectType, segment.findingKind),
    queryFn: () => api.getOwnershipCoverage(consumer, segment)
  });
}

export function useOwnershipExceptionsByTeamQuery() {
  return useQuery({ queryKey: ownershipKeys.exceptionsByTeam, queryFn: () => api.getOwnershipExceptionsByTeam() });
}

export function useOwnershipTeamsQuery(q: string, status: 'ACTIVE' | 'ARCHIVED' | '', enabled = true) {
  return useQuery({
    queryKey: ownershipKeys.teams(q, status),
    queryFn: () => api.listOwnershipTeams({ q: q || undefined, status: status || undefined, limit: 200 }),
    placeholderData: keepPreviousData,
    enabled
  });
}

export function useOwnershipTeamAliasesQuery(teamId: string | null) {
  return useQuery({
    queryKey: ownershipKeys.aliases(teamId ?? ''),
    queryFn: () => api.listOwnershipTeamAliases(teamId ?? ''),
    enabled: Boolean(teamId)
  });
}

export function useDirectoryPeopleQuery(q: string) {
  const trimmed = q.trim();
  return useQuery({
    queryKey: ownershipKeys.people(trimmed),
    queryFn: () => api.searchDirectoryPeople(trimmed, 50),
    enabled: trimmed.length >= DIRECTORY_MIN_QUERY,
    placeholderData: keepPreviousData
  });
}

export function useDirectoryGroupsQuery(q: string) {
  const trimmed = q.trim();
  return useQuery({
    queryKey: ownershipKeys.groups(trimmed),
    queryFn: () => api.searchDirectoryGroups(trimmed, 50),
    placeholderData: keepPreviousData
  });
}

export function useDirectoryGroupMembersQuery(groupId: string | null) {
  return useQuery({
    queryKey: ownershipKeys.members(groupId ?? ''),
    queryFn: () => api.listDirectoryGroupMembers(groupId ?? ''),
    enabled: Boolean(groupId)
  });
}

export function useOwnershipReviewQuery(state: 'OPEN' | 'RESOLVED' | 'DISMISSED', type: string) {
  return useQuery({
    queryKey: ownershipKeys.review(state, type),
    queryFn: () => api.listOwnershipReviewItems({ state, type: type || undefined, limit: 100 }),
    placeholderData: keepPreviousData
  });
}

export function useOwnershipEncryptionQuery(enabled: boolean) {
  return useQuery({ queryKey: ownershipKeys.encryption, queryFn: api.getOwnershipEncryption, enabled });
}

export function useOwnershipQualificationQuery(enabled: boolean, domain: OwnershipSwitchDomain = 'CORE') {
  return useQuery({ queryKey: ownershipKeys.qualification(domain), queryFn: () => api.getOwnershipQualification(domain), enabled });
}

function useOwnershipMutation<TArgs, TResult>(fn: (args: TArgs) => Promise<TResult>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => client.invalidateQueries({ queryKey: ownershipKeys.all })
  });
}

export function useCreateTeamMutation() {
  return useOwnershipMutation((payload: OwnershipTeamRequest) => api.createOwnershipTeam(payload));
}

export function useUpdateTeamMutation() {
  return useOwnershipMutation(({ teamId, payload }: { teamId: string; payload: OwnershipTeamRequest }) =>
    api.updateOwnershipTeam(teamId, payload));
}

export function useAddAliasMutation() {
  return useOwnershipMutation(({ teamId, alias, sourceKind }: { teamId: string; alias: string; sourceKind: string }) =>
    api.addOwnershipTeamAlias(teamId, alias, sourceKind));
}

export function useRemoveAliasMutation() {
  return useOwnershipMutation(({ teamId, aliasId }: { teamId: string; aliasId: string }) => api.removeOwnershipTeamAlias(teamId, aliasId));
}

export function useCreatePersonMutation() {
  return useOwnershipMutation((payload: DirectoryPersonCreate) => api.createDirectoryPerson(payload));
}

export function useSetPersonStatusMutation() {
  return useOwnershipMutation(({ personId, status, version }: { personId: string; status: 'ACTIVE' | 'INACTIVE'; version: number }) =>
    api.updateDirectoryPerson(personId, { status, version }));
}

export function useCreateGroupMutation() {
  return useOwnershipMutation((displayName: string) => api.createDirectoryGroup(displayName));
}

export function useSetGroupStatusMutation() {
  return useOwnershipMutation(({ groupId, status, version }: { groupId: string; status: 'ACTIVE' | 'INACTIVE'; version: number }) =>
    api.updateDirectoryGroup(groupId, { status, version }));
}

export function useAddMemberMutation() {
  return useOwnershipMutation(({ groupId, userId }: { groupId: string; userId: string }) => api.addDirectoryGroupMember(groupId, userId));
}

export function useRemoveMemberMutation() {
  return useOwnershipMutation(({ groupId, userId }: { groupId: string; userId: string }) => api.removeDirectoryGroupMember(groupId, userId));
}

export function useCloseReviewItemMutation() {
  return useOwnershipMutation(({ itemId, state, note }: { itemId: string; state: 'RESOLVED' | 'DISMISSED'; note?: string }) =>
    api.closeOwnershipReviewItem(itemId, state, note));
}

export function useProvisionEncryptionMutation() {
  return useOwnershipMutation<void, Awaited<ReturnType<typeof api.provisionOwnershipEncryption>>>(() => api.provisionOwnershipEncryption());
}

export function useAuthorityTransitionMutation(domain: OwnershipSwitchDomain = 'CORE') {
  return useOwnershipMutation(({ state, reportHash }: { state: OwnershipAuthorityState; reportHash?: string }) =>
    api.transitionOwnershipAuthority(domain, state, reportHash));
}

export function useIdentitySourcesQuery() {
  return useQuery({ queryKey: ownershipKeys.identitySources, queryFn: api.listIdentitySources });
}

export function useGroupMappingGroupsQuery(q: string) {
  const trimmed = q.trim();
  return useQuery({
    queryKey: ownershipKeys.mappingGroups(trimmed),
    queryFn: () => api.listGroupMappingGroups(trimmed, 100),
    placeholderData: keepPreviousData
  });
}

export function useSaveIdentitySourceMutation() {
  return useOwnershipMutation(({ sourceId, payload }: { sourceId: string | null; payload: IdentitySourceRequest }) =>
    sourceId ? api.updateIdentitySource(sourceId, payload) : api.createIdentitySource(payload));
}

export type IdentitySourceAction = 'pause' | 'resume' | 'disable' | 'sync' | 'fullScan';

export function useIdentitySourceActionMutation() {
  return useOwnershipMutation(({ sourceId, action }: { sourceId: string; action: IdentitySourceAction }): Promise<IdentitySource | IdentitySourceSyncRequest> => {
    switch (action) {
      case 'pause': return api.pauseIdentitySource(sourceId);
      case 'resume': return api.resumeIdentitySource(sourceId);
      case 'disable': return api.disableIdentitySource(sourceId);
      case 'sync': return api.syncIdentitySource(sourceId, false);
      case 'fullScan': return api.syncIdentitySource(sourceId, true);
    }
  });
}

export function useEnableIdentitySourceMutation() {
  return useOwnershipMutation(({ sourceId, previewToken }: { sourceId: string; previewToken: string }) =>
    api.enableIdentitySource(sourceId, previewToken));
}

export function useActivateGroupMappingMutation() {
  return useOwnershipMutation((payload: { externalGroupId: string; teamId: string; reason?: string; previewToken: string; confirmLarge: boolean }) =>
    api.activateGroupMapping(payload));
}

export function useRetireGroupMappingMutation() {
  return useOwnershipMutation(({ mappingId, ...payload }: { mappingId: string; reason?: string; previewToken: string; confirmLarge: boolean }) =>
    api.retireGroupMapping(mappingId, payload));
}

export function useDismissGroupMappingMutation() {
  return useOwnershipMutation((mappingId: string) => api.dismissGroupMapping(mappingId));
}

export type SourceCheck = { source: IdentitySource; mode: 'test' | 'preview' };

/**
 * A connection test or preview. Not cached and not an ownership write: preview samples hold full names and emails, so
 * they live only in this request's state; the panel starts it from the button click so it runs once per click.
 */
export function useSourceCheckMutation() {
  return useMutation<IdentitySourceConnectionTest | IdentitySourcePreview, Error, SourceCheck>({
    mutationFn: ({ source, mode }) => (mode === 'test' ? api.testIdentitySource(source.id) : api.previewIdentitySource(source.id))
  });
}

export function useCloudOwnershipSourcesQuery() {
  return useQuery({ queryKey: ownershipKeys.cloudSources, queryFn: api.listCloudOwnershipSources });
}

export type CloudSourceAction =
  | { kind: 'pause' | 'resume'; provider: CloudOwnershipSource['provider'] }
  | { kind: 'settings'; provider: CloudOwnershipSource['provider']; settings: CloudOwnershipSettingsRequest };

/** Pause, resume and the key/account-input switches of an AWS or GCP ownership producer (Phase 0B §2.1, §2.2). */
export function useCloudSourceActionMutation() {
  return useOwnershipMutation((action: CloudSourceAction): Promise<CloudOwnershipSource> => {
    switch (action.kind) {
      case 'pause': return api.pauseCloudOwnershipSource(action.provider);
      case 'resume': return api.resumeCloudOwnershipSource(action.provider);
      case 'settings': return api.updateCloudOwnershipSettings(action.provider, action.settings);
    }
  });
}

export function useAwsOrganizationsRoleQuery(enabled: boolean) {
  return useQuery({ queryKey: ownershipKeys.awsOrganizationsRole, queryFn: api.getAwsOrganizationsRole, enabled });
}

export function useSaveAwsOrganizationsRoleMutation() {
  return useOwnershipMutation((payload: { roleArn: string; externalId?: string | null }) => api.saveAwsOrganizationsRole(payload));
}

/** The role's connection test. Not an ownership write, so nothing is invalidated. */
export function useTestAwsOrganizationsRoleMutation() {
  return useMutation({ mutationFn: (accountId: string | undefined) => api.testAwsOrganizationsRole(accountId) });
}

/** Active workspace members matching `q` (server caps results at 25); the picker's data source. */
export function useOwnershipPrincipalsQuery(q: string, enabled = true) {
  return useQuery({
    queryKey: ['ownership', 'principals', q] as const,
    queryFn: () => api.listOwnershipPrincipals({ q: q || undefined, limit: 25 }),
    placeholderData: keepPreviousData,
    enabled
  });
}

/** Resolves a stored principal ID to a name; an inactive or foreign ID is a 404, shown as unavailable. */
export function useOwnershipPrincipalQuery(id: string | null) {
  return useQuery({
    queryKey: ['ownership', 'principal', id ?? ''] as const,
    queryFn: () => api.getOwnershipPrincipal(id ?? ''),
    enabled: Boolean(id),
    retry: false
  });
}
