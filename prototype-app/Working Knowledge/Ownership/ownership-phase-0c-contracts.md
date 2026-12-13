# Ownership Phase 0C: Release 3 contracts

Status: decisions D1–D7 approved November 23, 2026; migration numbers pending (D7); §1–§5 are the gate for Release 3
tasks after T0.1  
Plan: [ownership-capability-mvp-plan.md](ownership-capability-mvp-plan.md) §16.3 (rolling contracts) and §16.6 (Release 3)  
Spec: [ownership-release-3-plan.md](ownership-release-3-plan.md)  
Implementation plan: [ownership-release-3-implementation-plan.md](ownership-release-3-implementation-plan.md)  
Built so far: [ownership-phase-0a-design.md](../../docs/ownership/ownership-phase-0a-design.md) and [ownership-phase-0b-contracts.md](../../docs/ownership/ownership-phase-0b-contracts.md)

Release 3 needs one contract before any task after T0.1 starts. This document states what is fixed, which existing
schema and code each section builds on, and what stays **OPEN** until a task or a canary closes it. Signatures and
field names are copied from the Interfaces blocks of the implementation plan. Where a section has thin source
material, it records what the plan specifies and names the task that fixes the rest. Paths are relative to
`prototype-app/`.

| # | Contract | Section | Status |
|---|---|---|---|
| 0 | Decisions D1–D7 and migration symbols | §0 | Decisions approved (November 23, 2026); migration numbers pending |
| 1 | Entra and Okta directory | §1 | Contract written; open items listed |
| 2 | AI subjects, adapter, producer and switch | §2 | Contract written; tolerance OPEN until the canary |
| 3 | Exception model | §3 | Contract written |
| 4 | Investigation storage and evidence | §4 | Contract written; open points go to Tasks C1–C3 |
| 5 | Ticket per-batch override | §5 | Contract written |

## 0. Decisions and migrations

### 0.1 Decisions D1–D7

All seven decisions are **APPROVED** by the user (product owner) on **November 23, 2026**, as recorded in the
implementation plan. No personal name is recorded; the approver is "the user".

| # | Decision | Status | Date | Approver | Reason | Alternative considered |
|---|---|---|---|---|---|---|
| D1 | Deployed and pilot tenants stay LEGACY until the KMS tenant-key wrapper exists and the Release 2 block is cleared. Local and test tenants switch to canonical as each workstream lands. Cleanup (§16.7) is its own short phase right after Release 3. The pilot keeps every domain LEGACY with read waves off. Everything is built dark and behind authority checks. | APPROVED | 2026-11-23 | the user | The code dispatches either way, so one build serves an all-LEGACY pilot and a CORE-canonical tenant. Only the enablement runbook changes. | Make CORE canonical in the pilot. Rejected: it needs the KMS wrapper and a cleared Release 2 block. |
| D2 | A false positive is `findings.exception_type = FALSE_POSITIVE` on status SUPPRESSED. No new status value. | APPROVED | 2026-11-23 | the user | Keeps SUPPRESSED the one "not remediating" status; `CanonicalSuppressionMutationService` stays the only writer and the expiry and reopen jobs keep working. | Add FALSE_POSITIVE to the status check. Rejected: it touches every status reader. |
| D3 | Entra and Okta produce identities, groups and team membership. They produce no ownership claims in Release 3. | APPROVED (deviation from MVP §6.8 and §6.9, see §0.2) | 2026-11-23 | the user | Neither MVP section says which subject such a claim would target, and §2 does not require it. Directory people and groups have no subject to own. | Define the target subject and add task D6 to Release 3. Rejected for this release. |
| D4 | Legacy AI Grid owner rows are dropped as MVP §6.12 says. They are not converted or exported. | APPROVED | 2026-11-23 | the user | All tenant data is disposable test data, so nothing needs converting. | Convert CONFIRMED owners to MANUAL claims. Rejected: no live customer. |
| D5 | AI-BOM VULNERABILITY findings stay in the CORE domain. The AI-BOM resource shows the ownership of its linked AI artifact (MVP §6.12, §9.5). A declared resource with no `linked_artifact_id` shows Unowned with the reason "not linked to an AI artifact". | APPROVED | 2026-11-23 | the user | Fits MVP §6.11, where VULNERABILITY findings target an asset or occurrence, and keeps these findings from changing domain. | Move linked AI-BOM findings to the artifact subject (AI_GRID). Rejected: it changes their domain. |
| D6 | No unattended server mode for Configurations auto-finding rules. The rule run previews each CVE, creates tickets with the hash when every finding routes, and skips and reports the CVE otherwise. | APPROVED | 2026-11-23 | the user | A user starts the run, and a dialog per CVE is impractical. Skipping unroutable CVEs never creates unpreviewed tickets. | A server-side unattended mode that routes without a preview. Rejected. |
| D7 | Migrations are named by symbol (`M-EXC`, `M-AI`, `M-INV`, `M-PROJ`, `P-QUEUE`) and get their numbers when they merge, after the hardening branch has settled. | APPROVED | 2026-11-23 | the user | Several branches may take migration numbers; assigning at merge avoids collisions with the hardening branch. | Reserve numbers now. Rejected: the heads are still moving. |

Per D1, the enablement runbook (not the code) records which tenants are LEGACY, which are canonical and which waves
are on. Approval of D1–D7 is recorded; **approval of migration numbers is not** (§0.3).

### 0.2 Approved deviation from MVP §6.8 and §6.9 (D3)

MVP §6.8 lists "Entra/Okta: explicitly configured ownership attribute/group only, optional enrichment below
CMDB/cloud structured fields", and §6.9 gives it priority 6. Release 3 builds no such claim:

- Entra and Okta sources write identities, directory groups, group-to-team mappings and membership only.
- No ownership claim with an Entra or Okta source kind is created. Precedence position 6 stays reserved and unused.
- No task D6 (directory claims) exists. If the deviation is later rejected, the target subject must be defined first
  and a task added.
- Group-to-team mapping and `team_member` still work for ENTRA and OKTA groups (§1.6), so team membership, campaign
  TEAM recipients and notifications benefit.
- The traceability row for MVP §6.8 and §6.9 in the implementation plan names this deviation.

### 0.2a Approved deviation from MVP §5: who overrides ticket routing (F7)

**Approved by the user, November 24, 2026.** MVP §5 allows TENANT_ADMIN, INVENTORY_ADMIN and SECURITY_ANALYST (with a
reason) to override external ticket routing. The ticket preview and create endpoints admit PLATFORM_OWNER, TENANT_ADMIN
and SECURITY_ANALYST (phase-0B decision of November 14, 2026), and an override is only ever sent through them.

- An override, request-wide or per batch, is refused with 403 unless the caller holds TENANT_ADMIN, INVENTORY_ADMIN or
  SECURITY_ANALYST (`TicketRoutingService.OVERRIDE_ROLES`). A platform owner creates tickets on the derived routing only;
  the routing dialog hides the Override control for it (`canOverrideTicketRouting`).
- INVENTORY_ADMIN stays allowed by the override check, but it cannot reach the ticket endpoints, so in practice it cannot
  override. Giving it ticket creation would reopen the phase-0B decision; that is a product change, not part of Release 3.
- Test: `TicketRoutingPostgresIntegrationTest.onlyTheMvpOverrideRolesMayOverrideRouting`,
  `CveTicketRoutingDialog.test.tsx` (`platformOwnerCannotOverrideRouting`, `inventoryAdminCanOverrideRouting`).

### 0.3 Migration symbols

Migration numbers were assigned at merge after user confirmation (D7). The table records the numbers taken.

| Symbol | Line | Task | Contents | Status |
|---|---|---|---|---|
| `M-EXC` | tenant | B1 (also carries B2's table and B5's columns) | `findings.exception_type`, `finding_events.exception_type`, `finding_suppression_requests.exception_type`, `finding_exception_policy`, `campaign_exceptions` status check and `expires_at` | tenant V82–V87 (`V82__finding_exception_model`, `V83__finding_exception_policy`, `V84__finding_suppression_request_optional_expiry`, `V85__finding_compensating_control`, `V86__campaign_exception_lifecycle`, `V87__finding_suppression_request_optional_control`) |
| `M-INV` | tenant | C1 (plus the cache table from C2 only if the SLO is missed) | `investigations` and `investigation_runbook` columns, `investigation_action_evidence` | tenant V88 (`V88__investigation_ownership`) |
| `M-AI` | tenant | E1 | `ownership_subject_id` on `ai_security_artifacts` and `ai_grid_systems` | tenant V89 (`V89__ai_ownership_subjects`) |
| `M-PROJ` | tenant | F2, only if needed | finding projection ownership columns | SKIPPED by Task F2 — not needed, see §0.4 |
| `M-LINK` | tenant | F7 (STRIDE finding 1) | partial unique index `external_identity (tenant_id, source_id, user_id) WHERE user_id IS NOT NULL`: one linked identity per person per source | **tenant V90**, approved by the user, November 24, 2026 |
| `P-QUEUE` | platform | F3 (the spec allows at most one) | saved-queue storage change, if the task needs one | NOT USED by Task F3 — `ownerTeamId` and `ownershipStatus` are already persisted in the queue filter JSON, so there is no storage change; the symbol stays unused |

**Merge order** (from the plan's Execution order): `M-EXC` (B1), then `M-INV` (C1), then `M-AI` (E1), then `M-PROJ`
(F2, if needed). Each one bumps the four head files (`TenantSchemaCompatibility`, `application.yml`,
`application-prod.yml`, `MigrationCatalogTest`), so they are numbered and merged one at a time, never in parallel
branches. `P-QUEUE`, if it exists, is a platform migration and follows the platform line separately.

Rules that apply to every symbol: migrations are append-only; tenant files start with
`-- migration-guard: tenant-only` and platform files with `-- migration-guard: platform-only`; every new table has a
non-null `tenant_id`, FORCE RLS and tenant-inclusive foreign keys. B2 and B5 edit the unmerged `M-EXC` file in place;
that is allowed only because it is unmerged.

### 0.4 Open items

| Item | Owner | Blocks |
|---|---|---|
| ~~Migration numbers~~ RESOLVED: `M-EXC` V82–V87, `M-INV` V88, `M-AI` V89, `M-LINK` V90; `M-PROJ` and `P-QUEUE` unused | the user | none |
| ~~Whether F2 needs `M-PROJ`~~ RESOLVED: no. `finding_list_projection` is rebuilt per tenant by DELETE+INSERT (`FindingProjectionRefreshService`) on workflow events, and ownership propagation (claims, assignments, cache refresh) does not trigger it, so owner columns copied into it would go stale. F2 instead joins `ownership_effective_cache` (owner team and status) at query time in `FindingProjectionQueryService`, behind the findings wave. `FindingProjectionOwnershipPostgresIntegrationTest.queryPlanUsesIndex` seeds 100,000 findings and asserts the team filter drives from `ownership_effective_cache_team_idx` and `findings_ownership_subject_idx` with no sequential scan (first page about 34 ms, a nested loop on those two existing indexes). The controller offered tenant V90 for one additive index if the plan needed it; it did not, so no migration was taken. Reopen `M-PROJ` (tenant V90 or later) only if that budget is missed, and then ownership propagation must also trigger a projection refresh. `P-QUEUE` (F3) is likewise unused: F3 rejects a legacy owner key with 400 on save, while F8 answers a workflow owner-group write with 409 (input validation versus state conflict) | Task F2, F3 | none |
| AI_GRID dark-comparison tolerance (§2.6) | Canary tenant rehearsal | AI_GRID switch |
| Whether CVE coverage needs `cve_ownership_coverage_cache` (§4.5) | Task C2 measurement | `M-INV` content |

## 1. Entra and Okta directory contract

Scope: MVP §6.5 (Entra, steps 1–9) and §6.6 (Okta, steps 1–8) for people, groups and memberships. By D3 there are no
ownership claims. This section mirrors phase-0B §1.1–§1.10. The shared engine is the phase-0B §1.5 behavior moved out
of `ServiceNowDirectorySync` (Task D1); only the provider clients differ.

Enabling either provider on a deployed tenant is blocked on the KMS wrapper (D1), because directory PII is written
only through `TenantDataCipher` and writes fail with 503 while the tenant key is not ready. Qualification needs real
authorized Entra and Okta tenants.

### 1.1 Source registration

- One `identity_source` row per directory, `kind = 'ENTRA'` or `'OKTA'`. Several sources per tenant are allowed; each
  is separate. `POST /api/ownership/identity-sources` takes `kind`, and the request is a sealed type per kind
  (Task D2):

  ```java
  public sealed interface SourceRequest permits ServiceNowSourceRequest, EntraSourceRequest, OktaSourceRequest { String displayName(); }
  public record EntraSourceRequest(String displayName, String directoryTenantId, String clientId, String clientSecret,
          List<String> groupIds /* scope; empty = all */, String schedule) implements SourceRequest { }
  public record OktaSourceRequest(String displayName, String orgUrl, String clientId, String privateKeyPem /* or */, String apiToken,
          List<String> groupIds, String schedule) implements SourceRequest { }
  ```
- **Dedicated integration identity.** Entra uses an app registration with app-only tokens (client credentials). Okta
  uses an OAuth service app with private-key JWT (preferred) or an SSWS API token. Neither is shared with another
  connector. Entra's token flow follows the pattern of `IntuneGraphClient` without sharing its provider key.
- Secrets (`clientSecret`, `privateKeyPem`, `apiToken`) are write-only, stored in `identity_source.credentials_enc`
  through `TenantDataCipher`, and never returned by any API.
- Entra hosts: provider `entra-directory`, hosts `graph.microsoft.com` and `login.microsoftonline.com`
  (`OutboundHostPolicy`). Okta: provider `okta`, host validated per source from `orgUrl`: HTTPS only, and
  `*.okta.com`, `*.oktapreview.com`, `*.okta-emea.com`, or a custom domain listed in
  `HTTP_OUTBOUND_ADDITIONAL_ALLOWED_HOSTS`. The host is re-checked on every run.
- Lifecycle, schedule and the preview-then-enable rule are as phase-0B §1.1 and §1.6. Schedule is an ISO-8601
  duration validated by `OwnershipSourcePolicy.requireValidInterval` (15 minutes to 7 days, default `PT24H`).
- Flags (default off): `app.ownership.entra.directory-enabled` and `app.ownership.okta.directory-enabled`. Each kind
  also has its kill switch: `platform.ownership_kill_switches.source_kind` is `ENTRA` or `OKTA`. A kill switch blocks
  only that kind. A kind whose flag is off returns 409.
- Authorization: configure, test, preview, enable and sync need `CONFIGURE_IDENTITY_SOURCE` (`TENANT_ADMIN` only,
  MVP §5). Pause needs `PAUSE_SOURCE`. Mapping needs `MAP_GROUPS`.
- Enabling is blocked until tenant-key readiness passes (MVP §6.1 step 2); Task D2 tests the existing check.

### 1.2 Provider client contract

The shared engine calls providers through this interface (Task D1):

```java
public interface DirectoryProviderClient {
    String kind();                                   // "SERVICENOW" | "ENTRA" | "OKTA"
    List<String> tables();                           // ordered: users, groups, memberships
    Page fetch(Connection c, String table, ProviderCursor from, boolean complete);
    record ProviderCursor(String table, String token) { }   // opaque per provider; JSON in identity_source.sync_cursor
    record Page(List<ObservedRow> rows, ProviderCursor next, boolean last, boolean resetRequired) { }
    sealed interface ObservedRow permits ObservedUserRow, ObservedGroupRow, ObservedMembershipRow { }
}
```

The engine keeps every phase-0B §1.5 and §1.7 rule: the run row and advisory lock; the stale-run margin of 30
minutes; a per-page commit before the cursor advances; anomaly holds per table; complete-scan-only deactivation,
applied only to people whose `created_source_id` is this source; and manager resolution at the end of the users table.
`resetRequired = true` makes the engine discard the run's partial delta state and start a complete scan in the same
run, with deactivation deferred until that scan completes without a page error.

### 1.3 Entra: tables, mapping and errors

| Table | Request | Notes |
|---|---|---|
| `users` | `GET /v1.0/users/delta?$select=id,userPrincipalName,mail,displayName,givenName,surname,accountEnabled,employeeId,department` | |
| `groups` | `GET /v1.0/groups/delta?$select=id,displayName,members` | Memberships arrive through `members@delta`. |
| scoped groups | `$filter=id in (...)` | At most 50 ids per request. |

- **Cursor:** the `@odata.deltaLink` URL. **Every `nextLink` and `deltaLink` must be on `graph.microsoft.com`** or the
  run fails. Redirects are not followed (MVP §10.3); a 302 fails the page.
- **Mapping:**
  - `@removed` on a user gives `status = INACTIVE` only in a complete scan.
  - `accountEnabled = false` gives INACTIVE.
  - A member entry with `@removed` is a membership removal, applied only from a complete result. In a delta it is
    recorded as `rows_rejected` and confirmed by the next complete scan.
- **Errors:**
  - 410, or `syncStateNotFound`/`resyncRequired`, gives `Page.resetRequired = true`.
  - 429 or 503 honors `Retry-After` through `OutboundHttpClient`, with bounded retries.
  - 403 reports the missing permission (`User.Read.All` or `GroupMember.Read.All`). Required scopes are written in the
    setup documentation (MVP §10.3).
- A delta reset partway through a run deactivates nothing until the full resync completes without a page error
  (Review Focus 3; test `deltaResetMidRunDeactivatesNothingUntilResyncCompletes`).

### 1.4 Okta: tables, mapping and errors

- **Auth:** an OAuth service app with private-key JWT (scopes `okta.users.read`, `okta.groups.read`), or an SSWS token.

| Table | Request | Notes |
|---|---|---|
| `users` | `GET /api/v1/users?limit=200&search=lastUpdated gt "<ts>"` | A complete scan omits `search`. |
| `groups` | `GET /api/v1/groups?limit=200` | Records `lastMembershipUpdated`. |
| `memberships` | `GET /api/v1/groups/{id}/users?limit=200` | Only for groups whose `lastMembershipUpdated` is after the cursor. A complete scan reads every group. |

- **Pagination:** follow the `Link: rel="next"` header only when its host equals the source's validated `orgUrl`
  host. Redirects are not followed.
- **Rate limits:** read `X-Rate-Limit-Remaining` and `X-Rate-Limit-Reset`; back off when remaining is under 10%. 429
  honors the reset time.
- **Status:** `DEPROVISIONED` or `SUSPENDED` gives INACTIVE.
- Membership removal is applied only from a complete scan.

### 1.5 Identity linking

Phase-0B §1.4 applies unchanged to every provider: linking is non-destructive and never merges, deletes or relinks
people automatically. Consequences recorded for Release 3:

- The same email arriving from ServiceNow and Entra links to one person; the person is created only by the first source
  (test `sameEmailFromServiceNowAndEntraLinksOnePerson`).
- One email across Entra and Okta is one person with two identities (MVP §17.3 journey 4; test
  `oneEmailAcrossEntraAndOktaIsOnePersonWithTwoIdentities`).
- A provider never deactivates people created by another source.
- Directory people never gain Scoutgrid login, tenant membership or roles from a link (MVP §3).

### 1.6 Group-to-team mapping and resolution

- Mapping is allowed for SERVICENOW, ENTRA and OKTA groups (`GroupTeamMappingService`, `GroupMappingResolver`). The
  phase-0B §1.8 rules (explicit MANUAL or CSV row, `SUGGESTED` proposals only on an exact team name or alias, preview
  before activation) apply to all three kinds.
- **CMDB resolution step (1) stays `kind = 'SERVICENOW'`.** Entra and Okta mappings never feed CMDB `support_group`
  resolution (test `cmdbResolutionIgnoresEntraMappings`).
- Team membership from ENTRA and OKTA groups feeds campaign TEAM recipients and notifications. It produces no
  ownership claim (§0.2).

### 1.7 Schedule, health, metrics and alerts

- One scheduled entry runs every enabled source of every kind on the five-minute UTC schedule, skipped on `api` and
  `schema-migrator` nodes, and failing closed without an explicit tenant context (`DirectorySyncScheduler`, Task D5;
  MVP §11 test 4). Three consecutive failures set `state = 'ERROR'`.
- Metrics per tenant and source through the existing `MeterRegistry` pattern: last attempt, success and duration;
  cursor age; records fetched, created, updated, deactivated and rejected; membership changes; throttle count and
  retry-after seconds. Tags carry the tenant ID and source kind only, never names or emails.
- Alerts (documented in the Release 3 qualification section): repeated failure, cursor age above the freshness SLO, and
  a mass-deactivation anomaly. Runbooks: Entra delta token invalid; Okta or Entra throttling or a pagination failure;
  credentials invalid or expired; mass-deactivation anomaly pause.
- SLOs (MVP §13): incremental freshness 95% within the schedule plus 15 minutes; user and group search p95 under 500 ms
  at 100,000 and 300,000 users; a 300,000-user baseline load completes without blocking reads.

### 1.8 Schema and code impact

- **No migration is expected.** Tenant V21 already has `identity_source` (kind, encrypted credentials, `scope_config`,
  `mapping_config`, `sync_cursor`, `schedule`, state, health), `external_identity`, `external_group`,
  `directory_group_member`, `external_group_team_mapping` and `identity_import_run` (`PROVIDER_SYNC`). If a gap
  appears it goes in the next tenant migration and this section is updated first.
- Code: Tasks D1 (engine extraction, no behavior change), D2 (per-kind sources), D3 (Entra client), D4 (Okta client),
  D5 (scheduler, metrics, qualification).
- Tests: `MockRestServiceServer` contract tests for every external call (paging, foreign-host links, throttling,
  denied permission, redirect refusal); Postgres ITs for deactivation rules and linking.

### 1.9 Open items

| Item | Owner | Blocks |
|---|---|---|
| Real authorized Entra and Okta tenants for live qualification | Connector lead | Enabling outside test tenants |
| KMS tenant-key wrapper | Platform | Enabling on any deployed tenant (D1) |
| Required Entra and Okta scopes written in setup documentation | Tasks D3, D4 | Enabling |

## 2. AI subjects, adapter, producer and switch contract

Scope: MVP §6.11, §6.12, §15.3 and §15.4. AI families stay in the AI_GRID domain. Inheritance from a cloud account or
asset (CLOUD_BOM) into an AI subject is deferred.

### 2.1 Subjects and parent edges (Task E1)

- **Schema (`M-AI`):** `ai_security_artifacts` and `ai_grid_systems` each get `ownership_subject_id uuid NULL`, with a
  tenant-inclusive FK to `ownership_subject(tenant_id, id)` and a partial index `WHERE ownership_subject_id IS NULL`.
  Nothing is dropped; legacy owner columns are frozen and removed in cleanup.
- **Adapter:** `B/service/ownership/AiSubjectAdapter.java`.

  ```java
  public int registerArtifacts(int limit);   // AI_ARTIFACT, source_object_id = artifact id, context_key = ''
  public int registerSystems(int limit);     // AI_SYSTEM, source_object_id = stable_key, context_key = ''
  public int syncEdges(int limit);           // OWNERSHIP_PARENT: artifact -> system (current revision membership);
                                             // child -> parent for CONTAINS, CONTAINS_PROJECT, CONTAINS_RESOURCE, VERSION_OF
  ```
- Registration runs from `OwnershipMaintenanceJob` only when `stateFor(AI_GRID) != LEGACY`.
- Edges go through `OwnershipSubjectService`, which rejects cycles. A rejected edge, or one that would exceed depth 6,
  raises one deduplicated review item (type `CONFLICT`, detail `AI_EDGE_REJECTED`) and is skipped; every subject is
  still registered (Review Focus 5). An edge whose membership was removed in a later revision is retired.

### 2.2 Finding adapter (Task E2)

`FindingSubjectAdapterRegistry` gains an `AI_POSTURE` and `AI_EXPOSURE` case at version `ai-v1`, in `select`,
`linkFindings` and `linkBatch`, and `OwnershipMaintenanceJob` gains an AI link batch.

| Finding kind | Target |
|---|---|
| `AI_POSTURE` | The `finding_subjects` row with role PRIMARY: `subject_type = 'ARTIFACT'` gives the artifact's `ownership_subject_id`; `'SYSTEM'` gives the system's. |
| `AI_EXPOSURE` | The row with role `AFFECTED`, `subject_type = 'AI_SYSTEM'`. |

- Linking happens only when `stateFor(AI_GRID) != LEGACY`.
- Path nodes (ENTRY_POINT, ROOT_CAUSE artifacts) are explanation only and never become the subject.
- Differently owned PRIMARY targets yield CONFLICT (MVP §6.11 rule 4, §17.3 journey 14).
- AI-BOM VULNERABILITY findings stay with the CORE targets (D5). A declared resource shows its linked artifact's
  ownership; one with no `linked_artifact_id` shows Unowned with the reason "not linked to an AI artifact". Ownership
  text is never copied into BOM rows.

### 2.3 Producer (Task E3)

```java
public PublishResult publish(UUID runId); // record PublishResult(int claims, int unmapped, int ended)
```

- Called from `AiGridAssessmentWorker` after `resolveRun`, only when `app.ownership.ai-grid.producer-enabled` is on.
- **Inputs:** only the provider tag keys `AiGridOwnershipService` reads today: owner, ownedby, owneremail, team,
  applicationowner, businessowner. **Not inputs:** `ownership_rules` matches and CONFIRMED rows (D4).
- **Mapping:** the value maps by exact normalized team name or alias through `TeamNamespaceService`. A value that does
  not map raises an `UNMAPPED_VALUE` review item and the value is stored encrypted. An `owneremail` value is never
  turned into a team. Claims use `source_kind = 'AI_GRID'` and priority AI_GRID (4).
- **Anomaly:** `OwnershipSourcePolicy.anomalous` applies to each run.
- **Ending claims:** a tag that disappears ends the claim only when the artifact was fully observed in the run.
- **Freshness (MVP §12.1):** `stale_after = observed_at + max(2 × source interval, 24h)` and
  `expires_at = observed_at + min(max(3 × interval, 72h), 30d)`. The interval is the AI Grid discovery connector's
  schedule.
- **Authority:** `OwnershipResolutionService` pauses AI_GRID claims until AI_GRID is CANONICAL, the same pattern as
  AWS and GCP.
- **Metrics (MVP §14):** claims created, superseded, expired and rejected, and unmapped values, tagged with the tenant
  ID only.

### 2.4 Owner endpoint and legacy writers (Task E5)

`PUT /ai-artifacts/{id}/owner` dispatches on authority. While LEGACY it is unchanged, including the `owner_group`
write. Once CANONICAL the body is `{teamId, reason}` and it calls `ManualAssignmentService` on the artifact subject;
it stops writing `owner_group` and the AI owner columns. Once CANONICAL, `AiGridOwnershipService.resolveRun`, `update`
and `confirm`, and the owner stamps in `AiGridFindingService` and `AiGridExposureFindingService`, do nothing;
`upsertGap` derives `UNRESOLVED_OWNER` from the effective status.

### 2.5 AI false positives (Task B6)

The AI Grid disposition `FALSE_POSITIVE` is accepted only as a routing value: it calls the canonical FALSE_POSITIVE
suppression on the exposure's AI_EXPOSURE finding (§3) and records the disposition `REJECTED` with the reason. The
`TM/V1:711` check is unchanged. A FALSE_POSITIVE review in `finding_reviews` stays evidence only.

### 2.6 Qualification and switch (Task E4)

`OwnershipCutoverService` gains AI_GRID qualification (`addAiGridChecks`, AI link backlog, AI transition re-enqueue, AI
compare variant, AI_GRID allowed in `requireSwitchable`).

- **Gates:** every active artifact and system is registered; the AI link backlog is 0; the dark comparison of legacy
  `ai_security_artifacts.owner_name` against the effective team name is within tolerance; the producer has had no
  anomaly hold in the last 24 hours.
- **Tolerance: OPEN until the canary tenant rehearsal.** It is recorded here and in the qualification document once
  measured.
- **Evidence entries:** `evidence.aiLinkBacklogFindings`, `evidence.aiUnregisteredSubjects` and
  `evidence.aiCompareMismatches`, the same shape as CLOUD_BOM. On go, the report hash is bound, as in Release 2.
- **Rollback:** before the go decision, return to LEGACY. After it, turn off the AI read wave
  (`app.ownership.read-waves.ai`) and keep the claims. A no-go returns to LEGACY before acceptance.
- **Read wave (Task F1):** `OwnershipReadAdapter` gains `Consumer.AI` from `app.ownership.read-waves.ai`; a 24-hour
  per-tenant mismatch counter between the legacy owner label and the canonical team supports the wave observation
  (MVP §15.4).

### 2.7 Flags

New flags, all default off: `app.ownership.entra.directory-enabled`, `app.ownership.okta.directory-enabled`,
`app.ownership.ai-grid.producer-enabled`, `app.ownership.read-waves.ai`.

### 2.8 Open items

| Item | Owner | Blocks |
|---|---|---|
| AI_GRID dark-comparison tolerance | Canary rehearsal | AI_GRID switch |
| Whether policy artifact overrides (`ai_grid_policy_artifact_overrides`) get expiry and approval (spec decision, not in a Release 3 task) | Product owner | Not blocking; deferred |
| Inheritance from a cloud account or asset into an AI subject | — | Deferred |

## 3. Exception model contract

Scope: MVP §6.14, §7.3, §7.5, §8.5 and §9.9. One exception and false-positive lifecycle for every finding kind.
Exception state is not ownership: ownership changes never change exception state, and exceptions never change
ownership (Review Focus 4).

### 3.1 Type on findings (Task B1, `M-EXC`)

- By D2 there is no new status. SQL for `findings`:
  - add `exception_type varchar(24)` with CHECK `(exception_type IN ('DEFERRED','FALSE_POSITIVE','ACCEPTED_RISK'))`;
  - add CHECK `findings_exception_type_status_check`: `(exception_type IS NULL OR status = 'SUPPRESSED')`;
  - existing rows stay NULL, which reads as DEFERRED.
- SQL for `finding_events`: add `exception_type varchar(24)`, nullable.
- Java:

  ```java
  public enum FindingExceptionType { DEFERRED, FALSE_POSITIVE, ACCEPTED_RISK }
  public FindingEvent suppress(Finding finding, FindingExceptionType type, String reason, Instant suppressedUntil,
          UUID ruleId, String ruleName, SuppressionMutationSource source, String actor);
  // the existing 7-arg suppress(...) delegates with FindingExceptionType.DEFERRED
  ```
- `clearMetadata` and `reopen` set `exceptionType = null`. `copySuppression` copies it. `CanonicalSuppressionMutationService`
  stays the only writer.
- Outcome classifier: `classify(status, closedReason, exceptionType, campaignExcepted, reopenedSinceAdd)` gives
  SUPPRESSED with FALSE_POSITIVE → `Outcome.FALSE_POSITIVE`; SUPPRESSED with ACCEPTED_RISK → `Outcome.ACCEPTED_RISK`;
  any other SUPPRESSED → `Outcome.SUPPRESSED`. The closed `MANUAL_FALSE_POSITIVE` and `MANUAL_ACCEPTED_RISK` reasons
  still map as today. `sql(...)` gains the `exceptionType` column expression and both forms stay equivalent. This fixes
  the zero FALSE_POSITIVE campaign bucket.
- MVP §7.5 mapping: `exception_expires_at` = `suppressed_until`; `exception_state` is derived from status.

### 3.2 Policy for every finding kind (Task B2)

- SQL: table `finding_exception_policy`: `tenant_id uuid NOT NULL`, `finding_kind varchar(24)`, `severity varchar(16)`
  CHECK `IN ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')`, `max_days int` CHECK `1..365`, `request_required boolean`,
  `distinct_approver boolean`, `updated_by`, `updated_at`; PK `(tenant_id, finding_kind, severity)`, FORCE RLS,
  `tenant_isolation` policy.
- SQL: `finding_suppression_requests` gets `exception_type varchar(24) NOT NULL DEFAULT 'DEFERRED'` with the same
  value check as `findings`.
- Java:

  ```java
  public record ExceptionPolicy(int maxDays, boolean requestRequired, boolean distinctApprover) { }
  public ExceptionPolicy policyFor(Finding finding);          // row, else default below
  public void check(Finding finding, FindingExceptionType type, Instant until, SuppressionMutationSource source);
  ```
- **Defaults when there is no row:** CRYPTO uses `cbom_tenant_settings` with today's exact rules (critical and unknown
  severity require a request, and the different-approver setting applies). Every other kind: `maxDays = 365`,
  `requestRequired = false`, `distinctApprover = false`.
- **Per type:** ACCEPTED_RISK requires a finite `until` of at most `maxDays` and a non-blank compensating control.
  FALSE_POSITIVE allows a null `until`. DEFERRED requires `until`, except for CRYPTO, which follows today's rule.
- `CryptoSuppressionPolicyGuard` becomes a thin delegate that keeps its public methods; the CRYPTO-only guard in
  `FindingSuppressionRequestService` is removed.

### 3.3 Workflow API and owner snapshots (Task B3)

- `FindingWorkflowUpdateRequest` gains `String exceptionType`, `String decisionState` and `String compensatingControl`.
  `status=SUPPRESSED` with `exceptionType` in {DEFERRED, FALSE_POSITIVE, ACCEPTED_RISK} routes through
  `FindingExceptionPolicyService.check`; a missing `exceptionType` means DEFERRED.
- `decisionState` is validated against `FindingDecisionState` and written. UNDER_INVESTIGATION keeps status OPEN.
- The SUPPRESSED event row gets `owner_team_id` and `ownership_assignment_id` from `CampaignLedger.ownerNow` (the read
  suppression requests already use; tenant V23 added the columns). The owner at decision keeps the old team after an
  owner change; the current owner shows the new team (MVP §6.14 rule 7).
- A direct suppression the policy forbids returns 409.

### 3.4 Suppression rule predicates (Task B8)

Forbidden condition fields: `ASSET.owner`, and any field whose key matches `ownerGroup`, `ownerTeamId`,
`ownershipStatus`, `supportGroup` or assignee identity. A create or update using one returns 400
`SUPPRESSION_RULE_OWNERSHIP_PREDICATE`, naming the field. The nightly run skips any stored rule with a forbidden field
and logs its rule ID. `FindingsScoreService` still supplies `ASSET.owner` to scoring rules.

### 3.5 Campaign exceptions (Task B5, `M-EXC`)

Campaign exceptions stay campaign-local. SQL guard first:

```sql
DO $$ BEGIN IF EXISTS (SELECT 1 FROM campaign_exceptions WHERE status NOT IN ('PENDING_DECISION','APPROVED','REJECTED','EXPIRED')) THEN RAISE EXCEPTION 'campaign_exceptions has unknown status values; run the B5 data check'; END IF; END $$;
```

Then `CHECK (status IN (...))` and `expires_at timestamptz NULL`. `addException` accepts a future `expiresAt`;
`CampaignExceptionExpiryJob` (every 15 minutes, UTC, skipped on `api` and `schema-migrator` nodes, failing closed
without tenant context) sets APPROVED rows with `expires_at < now()` to EXPIRED and writes a campaign event. Unknown
status values in test data are handled by deleting and reseeding, never by editing the migration. The member picker
uses `q` and `cursor` paging instead of `limit: 200`.

### 3.6 Legacy and screens

The existing AUTO_CLOSED with `MANUAL_ACCEPTED_RISK` path stays readable as legacy. The unwritten `BomWorkflowStatus`
values ACCEPTED_RISK and FALSE_POSITIVE are read from the finding's `exceptionType` and documented as legacy (Task B7).
Screens: shared `ExceptionSummaryPanel` and `ExceptionStatusBadge` (MVP §9.15), list filters, an "Accept risk" action,
and exception counts on inventory and host detail (Task B7).

### 3.7 Rollback and open items

The new columns are additive and nullable, so null means legacy behavior; the policy table defaults to today's
behavior. No open items beyond the migration number (§0.3).

## 4. Investigation storage and evidence contract

Scope: MVP §6.15, §7.4, §8.7, §9.12 and §13. The plan specifies the storage below; points it leaves open are marked
"to be fixed by Task Cx".

### 4.1 Lead and coordinating team (Task C1, `M-INV`)

- SQL on `investigations`: add `lead_principal_id uuid NULL` and `coordinating_team_id uuid NULL`, each with a
  tenant-inclusive FK (team to `team(tenant_id, id)`). On `investigation_runbook`: add `lead_principal_id uuid NULL`.
- Submit and update requests gain `UUID leadPrincipalId` and `UUID coordinatingTeamId`. The lead must be an ACTIVE
  tenant membership, otherwise 400. The coordinating team must be an ACTIVE team. `assignedTo` is still accepted for
  the legacy UI and is left unchanged when `leadPrincipalId` is set.
- The coordinating team is not ownership: setting it changes no `ownership_assignment` and no finding.
- No backfill: existing `assigned_to` and `lead_analyst` values stay as read-only history text.

### 4.2 Analyst scope (MVP §5, scope b)

`ManualAssignmentService` today allows only scope (a), findings assigned to the analyst. Scope (b) is added: the
subject is in the current affected-subject set of a CVE investigation whose `lead_principal_id` is the analyst. The
server derives the subject set from the investigation and never trusts a subject ID from the client. The 30-day expiry,
100-descendant and 1,000-finding limits and the analyst alert are unchanged.

### 4.3 Action evidence (Task C1 schema, Task C3 writer)

`investigation_action_evidence`: `id`, `tenant_id`, `investigation_id`, `cve_external_id`, `action_type` (CHECK
`NOTIFY_EXPORT`, `CAMPAIGN_LAUNCH`, `TICKET_BATCH`, `EXCEPTION`), `team_id NULL`, `assignment_ids uuid[]`,
`finding_count int`, `payload_hash text`, `actor`, `created_at`. FORCE RLS and an append-only trigger.
`InvestigationEvidenceService` is its only writer:

```java
public UUID record(String actionType, UUID investigationId, String cveId, UUID teamId, List<UUID> assignmentIds,
        int findingCount, String payloadHash, String actor);
```

Per MVP §10.2, evidence and audit rows hold team IDs, assignment IDs and counts only. They hold no channel address and
no custom recipient address. The org-wide CVE suppress path writes an `EXCEPTION` evidence row (Task C7).
`CAMPAIGN_LAUNCH` and `TICKET_BATCH` are valid action types, but their writers are deferred (user decision,
2026-11-24) and assigned to no task; neither C3 nor C7 writes them.
**As built (Task C7):** the suppress writes its `EXCEPTION` row only when the CVE has a non-CLOSED investigation
(`investigation_id` is NOT NULL); otherwise only the audit event is written. The row has no team, `finding_count` is the
SUPPRESSED findings, and the hash covers CVE, reason code, duration and finding IDs, never the justification. It is
written after the suppress commits, so it is not atomic with it, like the existing suppress steps.

### 4.4 Notification preview and export (Task C3)

```java
public record NotificationRecipient(UUID teamId, String teamName, String channel /* team notification channel or null */,
        int assets, int openFindings) { }
public record NotificationPreview(List<NotificationRecipient> recipients, int excludedUnowned, int excludedConflict,
        List<UUID> teamsWithoutChannel, String previewHash) { }
public record NotificationExport(String fileName, String contentType /* text/plain */, String body, UUID evidenceId) { }
public NotificationPreview preview(Tenant tenant, String cveId);
public NotificationExport export(Tenant tenant, String cveId, String previewHash); // 409 if coverage changed
```

Endpoints `POST /{cveId}/notifications/preview` and `/export` on `CveDetailController`, for TENANT_ADMIN and
SECURITY_ANALYST. The export body has the same shape as today's `NotifyGroupsPanel` text. Each export writes one
evidence row per team and one `audit_events` row. A custom recipient appears in the preview only as an encrypted,
masked reference labeled "custom (not an owner)". Exports escape values beginning with `=`, `+`, `-` or `@`
(MVP §10.4).

**As built (Task C3):**

- **Targets.** `OwnershipReadAdapter.cveNotificationTargets` reads the CVE's OPEN VULNERABILITY findings with the same
  gate as coverage (CAMPAIGNS wave, CORE canonical) but **always the live walk**: an export writes permanent evidence,
  and the effective cache is never used for correctness-sensitive writes (V22). Recipients are teams owning at least
  one OPEN finding. `excludedUnowned` and `excludedConflict` count OPEN findings. A component-only finding takes its
  asset from the component and is never dropped. Not canonical: preview and export return 409
  `OWNERSHIP_NOT_CANONICAL`, and the existing client-side panel is unchanged. The live walk's cost at very large CVEs
  (§4.5: about 1.1 s at 100,000 distinct subjects) is not under the coverage SLO; it was not separately measured.
- **Channel.** The team address is write-only (phase-0B §4.6), so `channel` is `"EMAIL"` when one is set and null
  otherwise. No address is returned, exported, audited or written to evidence.
- **Custom recipients.** `preview(tenant, cveId)` has no custom-recipient input, so none appear; the masked
  "custom (not an owner)" reference waits for the UI task that adds one.
- **Hash.** SHA-256 over stable IDs: per bucket (TEAM per team, UNOWNED, CONFLICT) its counts, an MD5 digest of its
  sorted finding IDs and its origin assignment IDs, plus each recipient's channel presence. A rename does not change
  it; any change to which findings are covered does, even when the counts match.
  Export recomputes it and returns 409 `NOTIFICATION_PREVIEW_CHANGED` on a mismatch, writing nothing.
- **Investigation.** Evidence rows need an investigation (`investigation_id bigint NOT NULL`), so the export attaches
  to the CVE's most recently updated non-CLOSED investigation and returns 409 `INVESTIGATION_REQUIRED` when there is
  none. `InvestigationEvidenceService.record` takes `Long investigationId` (the sketch above says UUID).
- **Body.** One block per team, `Group: … / Subject: … / body`, joined by `---`, with the standard-patch template
  (the export takes no user template; the UI task can add one; tokens are filled in one pass), due date `TBD`,
  severity the highest across the CVE's source rows, and at most 500 asset names per team (one per asset, by name)
  followed by `(+N more)`. Control characters in substituted values become spaces before the formula escape, so a name
  cannot start a line or forge a block. At most 1,000 teams (422 `TOO_MANY_RECIPIENTS`); none is 409 `NO_RECIPIENTS`.
  Archived teams that still own findings remain recipients (they are the owner of record). Exporting the same preview
  again writes new evidence rows; the bound hash meets MVP §8.4 and repeats are not suppressed.
- **Evidence and audit.** One `NOTIFY_EXPORT` row per team (team ID, sorted origin assignment IDs, open-finding count,
  SHA-256 of the team's block) and one `cve_detail.notifications.exported` audit event (CVE, investigation, preview
  hash, team IDs, evidence IDs, counts), in one transaction. `NotificationExport.evidenceId` is the first team's row;
  the audit event lists all of them.
- **Not in C3 (user decision, 2026-11-24):** the `CAMPAIGN_LAUNCH` and `TICKET_BATCH` evidence writers named in §4.3
  stay out of C3 and are not assigned to a task yet.

### 4.5 Coverage endpoint (Task C2)

```java
public record CoverageBucket(String bucket /* TEAM|UNOWNED|CONFLICT|PENDING_MIGRATION */, UUID teamId, String teamName,
        int assets, int occurrences, int openFindings, Map<String, Integer> exceptionStates /* outcome -> count */) { }
public record CveOwnershipCoverage(String cveId, boolean canonical, List<CoverageBucket> buckets, int staleCount) { }
public CveOwnershipCoverage coverage(Tenant tenant, String cveId);
```

- `GET /api/cve-detail/{cveId}/ownership-coverage`, open to TENANT_ADMIN, SECURITY_ANALYST and READ_ONLY_AUDITOR.
- It reads through `OwnershipReadAdapter` with the CAMPAIGNS consumer (MVP §15.4 wave 3), is read-only and does not link
  findings. It groups by team ID, not name. When the domain is not canonical, every row is PENDING_MIGRATION with the
  legacy label. `exceptionStates` uses `CampaignOutcomeClassifier.sql` (§3.1). `supportGroup` stays on the DTO as
  evidence only.
- **SLO (MVP §13):** coverage p95 under 1 second at 100,000 affected occurrences. **Met with `ownership_effective_cache` enabled; the live walk misses it at 100,000 distinct subjects (Task C2; evidence below).** If the cache path ever misses, add a
  projection table `cve_ownership_coverage_cache` keyed by `(tenant_id, cve_external_id)`, holding only stable IDs and
  counts, refreshed within 60 seconds of ownership propagation and reconciled as in MVP §12.4. That adds a migration
  to `M-INV`.

**EXPLAIN evidence (measured, Task C2, fix round 1):** the aggregate lives in `OwnershipReadAdapter.cveCoverage` (CAMPAIGNS
consumer) and branches on `ownership_effective_cache` like `filter` and `forAllAssets`. `CveCoverageSeed` builds a
phase-0A-shaped topology for one CVE: findings on hosts, hosts under 200 applications under 40 portfolios under 20 org
units through `OWNERSHIP_PARENT` edges (a host resolves 3 hops up), org units owning 20 teams with one real claim each, one
application in 7 overriding its org, 4% of hosts owned directly, 2% of hosts in CONFLICT (two claims, two teams), 10% of hosts
with no parent and no claim (UNOWNED), 5% of occurrences suppressed. It runs `ANALYZE`, then 1 warm-up and 20 timed runs on
local PostgreSQL (developer Mac). Two shapes, both 100,000 affected occurrences:

| Shape | Cache off (live walk) p95 | Cache on p95 | SLO 1,000 ms |
|---|---:|---:|---|
| 25,000 hosts x 4 occurrences (25,000 distinct subjects) | 384 ms (a later run on a slower machine: 620 ms) | 198 ms (183-230 over three runs) | both pass |
| 100,000 hosts x 1 occurrence (100,000 distinct subjects, worst case) | **1,135 ms** (second run 1,144 ms) | 405 ms (313-470 over three runs) | **cache off MISSES; cache on passes** |

**Ruling recorded:** the coverage SLO is met only with `app.ownership.effective-cache.enabled=true` once a CVE's findings span
about 100,000 distinct subjects; without the cache it holds only while the affected subjects number far fewer (25,000 in the
first shape). This matches phase 0A §7 (the live walk misses the coverage budget, the cache passes it). Because the cache
meets the SLO, `cve_ownership_coverage_cache` was **not** added and no migration was taken (tenant head stays V88). Enable the
cache before turning the CAMPAIGNS wave on for a tenant with CVEs of this size.

`staleCount` and the cache. With the cache on, a linked subject with no cache row, or one whose row is invalidated, is
awaiting refresh (the "refreshing" state of `OwnershipReadAdapter.coverage` and the null status of `forAllAssets`). Coverage
keeps such findings **out of every bucket** (they are not UNOWNED and not counted as current) and adds them to `staleCount`.
On the live walk `staleCount` counts findings whose owner claim has gone stale, and those findings stay in their owner's
bucket. So `staleCount` means "findings whose owner cannot be trusted yet" on both paths, but it is not additive: with the
cache off the stale findings are inside the buckets, with it on the refreshing findings are outside them. Clients must not
derive totals from `staleCount`.
Staleness of a claim is not cached, so with the cache on only refresh state is reported. The adapter applies the read-wave
and CORE gate itself (`cveCoverage(Consumer, cveId)` returns the `canonical` flag), so a caller cannot bypass it.

Cache-off plan, 25,000 x 4 (`EXPLAIN (ANALYZE, BUFFERS)`, long key/expression lines elided, execution 416 ms):

```
GroupAggregate  (cost=112440.38..115315.39 rows=10001 width=156) (actual time=357.697..414.089 rows=86 loops=1)
  Buffers: shared hit=620369, temp read=1679 written=1681
  CTE fx
    ...
                                                  Buffers: shared hit=476963
                                                  ->  CTE Scan on walk  (cost=0.00..0.22 rows=11 width=54) (actual time=0.000..0.007 rows=3 loops=25000)
                                                        Buffers: shared hit=476963
                                      ->  Index Scan using ownership_assignment_direct_idx on ownership_assignment a  (cost=0.28..8.30 rows=1 width=56 ...
                                            Index Cond: (subject_id = walk.current_id)
                                            Filter: ((role)::text = 'TECHNICAL_OWNER'::text)
                                            Buffers: shared hit=72500
                                      SubPlan 3
                                        ->  Index Scan using ownership_claim_active_subject_idx on ownership_claim c  (cost=0.28..8.30 rows=1 width=0) ...
                                              Index Cond: ((subject_id = a.subject_id) AND ((role)::text = 'TECHNICAL_OWNER'::text))
                                              Filter: ((priority = a.winning_priority) AND ((stale_after IS NULL) OR (stale_after > now())))
                                              Buffers: shared hit=67500
Planning:
  Buffers: shared hit=14
Planning Time: 0.734 ms
Execution Time: 416.150 ms
```

Cache-off plan, 100,000 x 1 (the miss case; execution 1,229 ms in the plan run, p95 1,135-1,144 ms over 20 runs; the cost is the
100,000 `ownership_effective_for` walks):

```
GroupAggregate  (cost=51764.29..52722.63 rows=3334 width=156) (actual time=1169.430..1226.925 rows=85 loops=1)
  Buffers: shared hit=2937851, temp read=1750 written=1774
  CTE fx
    ...
                                                  Buffers: shared hit=2373909
                                                  ->  CTE Scan on walk  (cost=0.00..0.22 rows=11 width=54) (actual time=0.000..0.008 rows=3 loops=100000)
                                                        Buffers: shared hit=2373909
                                      ->  Index Scan using ownership_assignment_direct_idx on ownership_assignment a  (cost=0.28..8.30 rows=1 width=56 ...
                                            Index Cond: (subject_id = walk.current_id)
                                            Filter: ((role)::text = 'TECHNICAL_OWNER'::text)
                                            Buffers: shared hit=290000
                                      SubPlan 3
                                        ->  Index Scan using ownership_claim_active_subject_idx on ownership_claim c  (cost=0.28..8.31 rows=1 width=0) ...
                                              Index Cond: ((subject_id = a.subject_id) AND ((role)::text = 'TECHNICAL_OWNER'::text))
                                              Filter: ((priority = a.winning_priority) AND ((stale_after IS NULL) OR (stale_after > now())))
                                              Buffers: shared hit=270000
Planning:
  Buffers: shared hit=16
Planning Time: 0.836 ms
Execution Time: 1229.344 ms
```

Cache-on plan, 25,000 x 4 (execution time in the last lines):

```
GroupAggregate  (cost=29427.60..31428.35 rows=50060 width=156) (actual time=128.882..183.877 rows=86 loops=1)
  Buffers: shared hit=4114, temp read=1679 written=1681
  CTE fx
    ...
                                ->  HashAggregate  (cost=1124.38..1126.38 rows=200 width=16) (actual time=54.327..55.282 rows=25000 loops=1)
                                      Batches: 1  Memory Usage: 1825kB
                                      Buffers: shared hit=3404, temp written=781
                                      ->  CTE Scan on fx fx_1  (cost=0.00..1000.00 rows=49750 width=16) (actual time=0.000..46.122 rows=100000 loops=1)
                                            Filter: (sid IS NOT NULL)
                                            Buffers: shared hit=3404, temp written=781
Planning:
  Buffers: shared hit=15
Planning Time: 0.398 ms
Execution Time: 186.968 ms
```

### 4.6 Other storage points

- Manual finding creation: `CreateManualFindingRequest` gains `UUID assigneePrincipalId`, which writes
  `findings.assignee_principal_id` after checking the principal is an ACTIVE member. The legacy `OwnershipRuleService`
  stamp applies only while `stateFor(CORE) == LEGACY`; otherwise `FindingSubjectAdapterRegistry.linkFindings` links the
  subject (Task C4). An assignee never changes ownership.
- Campaign preview: `POST /api/campaigns/preview` (writer roles) links findings first and then computes
  `CampaignLedger.preview`, in a read-write transaction, so its owner distribution matches the snapshot create records.
  It writes no campaign rows, and linking is a no-op while no domain is CANONICAL. Read-only roles have no preview,
  as before (Task C6).
- Rollback: the new columns are additive, so the old UI keeps reading `assigned_to`; the campaigns wave covers coverage
  and campaign launch, and the tickets wave covers batching.

## 5. Ticket per-batch override contract

Scope: MVP §9.13 and spec Part 5 (Tasks A1–A4). Builds on phase-0B §4.9 (server-derived routing, signed preview hash,
override with reason).

### 5.1 Backend shapes (Task A1)

```java
public record BatchOverride(String assignmentGroup, String reason) { }
public record Choice(String selectedAssignmentGroup, String assignmentGroupOverride, String overrideReason,
                     Map<String, BatchOverride> batchOverrides) {
    public static Choice none();                        // batchOverrides = Map.of()
    public static String batchKey(String bucket, UUID teamId); // "TEAM:<uuid>", "UNOWNED", "CONFLICT"
}
```

JSON field on all three request DTOs (`CreateServiceNowIncidentRequest`, the ticket preview request, and the request
behind `POST /api/findings/{id}/ticket`):
`batchOverrides: { "<batchKey>": { "assignmentGroup": "...", "reason": "..." } }`.

### 5.2 Rules

- A request-wide override (`assignmentGroupOverride`) and `batchOverrides` are mutually exclusive. Sending both is a
  400.
- An overridden batch keeps its own bucket and team and gets `routingSource = OVERRIDE`.
- The key `CONFLICT` turns the conflict findings into one OVERRIDE batch.
- The reason is required, at most 500 characters (`MAX_OVERRIDE_REASON`), and goes into each finding's audit row.
- The digest adds one line per entry, sorted by key: `O|<key>|<group>`. A different override at create than at
  preview raises `RoutingChangedException`.
- A create whose component IDs differ from the previewed set returns 409 `TICKET_ROUTING_CHANGED` with a fresh
  preview and creates no tickets (Review Focus 1).
- A selection mixing finding kinds or domains previews `canonical=false` for the whole request, with a null routing
  hash, and the legacy path applies (Review Focus 2).
- With the tickets wave off, preview returns `canonical=false` and every caller keeps its current behavior.

### 5.3 Frontend contract (Tasks A2–A4)

```ts
export type CveTicketTarget = { cveId: string; componentIds: string[]; base: Omit<CreateServiceNowIncidentRequest, 'routingHash'> };
export function useCveTicketRouting(target: CveTicketTarget): {
  preview: UseQueryResult<TicketPreview>; create: (choice: TicketChoice) => Promise<FindingTicketResponse[]>;
};
export function CveTicketRoutingDialog(props: { target: CveTicketTarget; open: boolean; onClose(): void;
  onCreated(tickets: FindingTicketResponse[]): void }): JSX.Element;
```

- `CreateServiceNowIncidentRequest` gains `routingHash?`, `selectedAssignmentGroup?`, `assignmentGroupOverride?`,
  `overrideReason?` and `batchOverrides?`; `TicketPreviewRequest` gains `batchOverrides?`.
- Non-canonical preview: the existing group selection, create without a hash. Canonical: one row per batch (team,
  group, routing source, count), unroutable findings with reasons, the excluded count, and an Override control that
  requires a reason. A 409 replaces the preview and shows "Routing changed; review and confirm again".
- Callers: Findings bulk action (one dialog per CVE, `componentIds` exactly the selected findings'), Finding detail
  (through `FindingTicketDialog`), Vuln Repo CVE assets, the workbench, and the Configurations rule run. Per D6 the
  rule run previews each CVE: if `canonical && unroutable.length === 0` it creates with `routingHash`; if canonical
  with any unroutable finding it skips the CVE, adds one to `totalSkipped` and records
  `"<cve>: <n> findings need routing (conflict or no group)"` in `cveErrors`; if not canonical it keeps the current
  behavior.
- AI tickets: `AiGridFindingIncidentController` stays on the legacy path until AI_GRID is canonical.

### 5.4 Schema impact and open items

No schema change: the per-finding audit row already records the override reason. No open items.

## 6. Dashboards and governed exports (Task F5)

### 6.1 Anchors and rulings

- The CVE report export is `CveDetailController` `POST /{cveId}/export`. **There is no findings CSV endpoint**, so no
  findings export is governed in Release 3. Any export added later must use `GovernedExportService`.
- "PII columns" means a person name, email or employee ID. An export that carries an owner carries both
  `currentOwnerTeam` and `ownerTeamAtDecision` as separate fields. The CVE report and the C3 notification export carry
  no person column and no decision owner, so they carry neither.

### 6.2 Governed export

`GovernedExportService` (`begin(spec)` then `record(spec)`, or `export(spec, body)` for text):

- **Role:** the caller must hold one of `spec.allowedRoles`, else 403. The controller's `@PreAuthorize` stays.
- **Reason:** required (422 `REASON_REQUIRED`) when the export has PII columns; at most 300 characters.
- **Quota:** `TenantQuotaService.assertCanExportRows(tenant, rows)` before any evidence or audit write.
- **Audit:** exactly one `audit_events` row per export, written after the export is built. The payload is references
  and counts only plus `rowCount`, `piiColumns` and `reasonProvided`; never the reason, recipients or values (§10.2).
- **Watermark:** `Exported by <actor> at <ts> for tenant <slug>; reason: <reason>` (`none` when no reason), one line
  whatever the values hold. Text bodies start with it; the JSON report carries it as a `watermark` field.
- **Escaping:** `GovernedExportService.escapeCell` flattens control characters and quotes values starting with `=`,
  `+`, `-` or `@`.

Applied to the CVE report (`cve_detail.report.exported`; TENANT_ADMIN, SECURITY_ANALYST, READ_ONLY_AUDITOR; one row;
optional `reason` in the request) and to the C3 notification export (`cve_detail.notifications.exported`; the service
replaces C3's own audit write, so there is still exactly one audit row; the watermark is prepended outside the hashed
per-team block).

### 6.3 Endpoints

- `GET /api/ownership/coverage?consumer=&subjectType=&findingKind=` accepts INVENTORY, FINDINGS, CAMPAIGNS, TICKETS and
  AI. `subjectType` narrows to rows whose subject has that type (an asset's own type for INVENTORY); `findingKind`
  (default VULNERABILITY) picks the domain whose authority decides the state. 400 for an unknown value.
- `GET /api/ownership/exceptions-by-team` (`VIEW_OWNERSHIP`): suppressed VULNERABILITY findings counted by current owner
  team and exception type (a missing type reads as DEFERRED; no owner team is `teamId: null`). Empty rows with
  `authorityState: LEGACY_PENDING_MIGRATION` while CORE is not canonical for the findings wave.

No schema change.

## 7. Finding assignee as an application principal (Task F8)

- `FindingWorkflowUpdateRequest` and `FindingBulkWorkflowRequest` gain `assigneePrincipalId` (an ACTIVE member of the
  workspace: 404 when there is no membership here, 400 when inactive). The bulk request also accepts `ownerGroup`. A
  bulk request validates the assignee once, not per row. `FindingResponse` gains `assigneePrincipalId`.
- The assignee is stored in `findings.assignee_principal_id` (written by `FindingWorkflowService`, mapped read-only on
  the entity so a flush cannot overwrite it) and never touches the owner team, subject, claims or assignments.
- A free-text `ownerGroup` on a finding whose domain is canonical for the findings consumer is **409**
  (`OWNER_GROUP_CANONICAL`); the domain comes from the finding kind (`domainForFindingKind`) and the findings wave.
  On the bulk path the canonical rows are refused one by one in `rejected: [{findingId, status: 409, reason}]` and
  **nothing** from the request is applied to them (no half-routing); legacy rows in the same request are applied in full.
- Bulk still applies each row through `applyWorkflowUpdate`, so suppression goes through
  `CanonicalSuppressionMutationService` and the exception policy: there is no second writer.
- Canonical per row is the envelope's `authorityState` on the finding; there is no extra wave endpoint.
