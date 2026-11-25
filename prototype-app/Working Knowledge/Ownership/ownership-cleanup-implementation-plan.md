# Ownership Cleanup (§16.7 / §15.5) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove the legacy free-text ownership model (`ownership_rules`, `owner_group`, `support_group` as authority,
owner-group edit/filter UI, compatibility adapter and transition flags) so that every ownership display traces to a direct
or inherited effective assignment.

**Architecture:** Strangler in reverse, in four stages: (1) ledger and gates, (2) remove readers, then writers, behind the
still-present columns, (3) remove the compatibility adapter and flags, (4) one forward-only contract migration that drops
the storage. Code is removed before storage so every stage is independently revertible by `git revert` until Stage 4
ships. Stage 4 is irreversible and runs only after sign-off.

**Tech Stack:** Java 17, Spring Boot, Flyway tenant/platform lines, PostgreSQL ITs; React/TypeScript, Vitest.

**Spec:** [ownership-capability-mvp-plan.md](ownership-capability-mvp-plan.md) §15.3–§15.5, §16.7, "Cleanup and general
availability" in Implementation status; [ownership-release-3-qualification.md](ownership-release-3-qualification.md) for the
open Release 3 items.

Paths relative to `prototype-app/`. `B` = `backend/src/main/java/com/prototype/vulnwatch`, `BT` = `backend/src/test/java/com/prototype/vulnwatch`,
`TM` = `backend/src/main/resources/db/migration/tenant`, `F` = `frontend/src`.

## Global Constraints

- DDL is forward-only and append-only; never edit a shipped migration. Tenant head is **V90**, so the contract migration is
  **V91** (re-confirm against the repo first; bump `TenantSchemaCompatibility`, `application.yml`, `application-prod.yml`
  and `MigrationCatalogTest` together, as V81 did).
- No push, merge or PR without explicit approval. Work on a new branch from the Release 3 tip.
- There is no live customer; all tenant data is disposable test data, so no data migration. That changes only if a real
  customer goes live before Stage 4.
- Suppression-rule condition matching is shared code and stays (MVP §6.14): remove only the ownership-rule engine and UI.
- `ownership_rules` consumers and the AI Grid owner columns stay until the AI Grid domain is CANONICAL.

## Review Focus

- Unmigrated `LEGACY` domain still reading `owner_group` after code removal: a tenant with any domain not `CANONICAL` must
  fail the cleanup startup guard, not render blank owners.
- Stored saved queues or filters that persist `ownerGroup`: must be dropped or rejected with a clear error, not silently
  return all rows.
- Software identity `support_group` (CMDB support group `sys_id` kept with name): the ServiceNow producer reads it as claim
  evidence; do not drop what the producer needs.
- Flyway on a populated tenant at V90: V91 must succeed with data present and with indexes/views that reference the columns.
- Cloned/adopted tenants missing objects: drops use `IF EXISTS` (same class as the V77 trigger and `ownership_effective_for` gaps).

## Task 0: Preconditions and removal ledger (no code deleted)

**Files:**
- Create: `Working Knowledge/Ownership/ownership-cleanup-ledger.md`
- Create: `scripts/ownership-legacy-scan.sh`

**Interfaces:**
- Produces: a ledger table (file, symbol, kind READER|WRITER|STORAGE|FLAG|TEST, replacement, task that removes it) and a
  scan script that exits non-zero while any listed pattern remains outside the allow-list.

- [ ] **Step 1: Confirm the gates in writing** (stop here if any is false): all three domains CORE, CLOUD_BOM, AI_GRID are
  `CANONICAL` on the canary tenant; every consumer read wave has run on canonical for the approved stability window; the
  Release 3 OPEN items in the qualification doc that touch ownership correctness are closed or explicitly accepted by you.
  Currently the pilot is **all-LEGACY (D1)**, so this gate is false today.
- [ ] **Step 2: Write `scripts/ownership-legacy-scan.sh`** running `grep -rIlE 'ownerGroup|owner_group|supportGroup|support_group|ownership_rules|OwnershipRule|owner-group'` over `backend/src/main`, `backend/src/test`, `frontend/src`, excluding the allow-list file `scripts/ownership-legacy-allowlist.txt` and `TM/V1__*`, `TM/V24__*`, `TM/V91__*`. Run it; expected: lists the baseline (about 63 backend main files, 46 backend test files, 33 frontend files at this scan).
- [ ] **Step 3: Fill the ledger** from the scan, classifying each hit. Seed groupings below.
- [ ] **Step 4: Review the ledger with the owner of each area; get sign-off to start Stage 2.**

Seed classification (from the scan on `feat/ownership-release-3`):

| Group | Files | Disposition |
|---|---|---|
| Legacy rule engine | `OwnershipRule`, `OwnershipRuleController/Service/Repository`, `OwnershipRuleRequest/Response`, `InvestigationOwnershipRules` | Delete (Task 3) |
| Finding free-text owner | `Finding`, `Asset`, `Ci`, `FindingResponse`, `FindingsFilter(+Request)`, `FindingWorkflow*`, `FindingBulkWorkflow*`, `FindingFilterSpecifications`, `FindingListProjection/ProjectionQuery/ProjectionRefresh/Query/QueueResolution`, `PersonalFindingQueueService`, `FindingCorrelationMutationService`, `FindingRepository`, `AssetRepository`, `HostAssetSummaryResponse`, `HostFindingResponse`, `CveDetail*` | Reader/writer removal (Tasks 2, 3) |
| CI/CMDB writers | `CiResolutionService`, `CmdbInventoryIngestionRunner`, `ServiceNowCmdbConfigService`, `SoftwareIdentityMetadata*` | Keep `support_group` only where the ServiceNow producer needs it as claim evidence; remove owner writes (Task 3) |
| AI Grid | `AiGrid{Api,ExposureFinding,Finding,OwnerAssignment,OwnerAuthority,Ownership,R2Certification,RunMetrics}Service`, `AiOwnershipReadService` | Last, after AI_GRID canonical (Task 4) |
| Campaign/ticket text | `CampaignDtos`, `CampaignService`, `CampaignLedger`, `TicketRequest`, `JiraTicketingProvider`, `ServiceNowIncidentService` | Remove free-text owner fields; keep routed group text (Task 3) |
| Compat/transition | `OwnershipReadAdapter`, `OwnershipCutoverService`, `GroupMappingResolver`, `GroupTeamMappingService`, `OwnershipPrincipalService`, `ServiceNowOwnershipProducer` | Remove LEGACY branch and flags, keep canonical path (Task 5) |
| Demo data | `CustomerDemoDatasetService`, `LegacyGithubSyncRunBackfillService` | Reseed via canonical APIs / delete (Task 3) |
| Frontend | `api/client.ts`, `types/ownership.ts`, `features/{cbom,configurations,cve-workbench,findings,inventory,ownership,software-identities}`, pages `{Configurations,FindingDetail,Findings,HostAssetDetail,Inventory,SoftwareIdentityDetail,VulnRepoCveAssets}` and their tests, `test/fixtures.ts` | Task 2 |

## Task 1: Startup guard and kill-switch for cleanup readiness

**Files:**
- Create: `B/service/ownership/OwnershipCleanupReadiness.java`
- Test: `BT/service/ownership/OwnershipCleanupReadinessTest.java`

**Interfaces:**
- Produces: `boolean OwnershipCleanupReadiness.allDomainsCanonical(String tenantId)` and a Spring `ApplicationRunner` that, when `app.ownership.cleanup.enforce=true`, fails startup if any active tenant has a domain not `CANONICAL`.

- [ ] **Step 1: Write failing tests** `allDomainsCanonical_false_whenAnyDomainLegacy`, `allDomainsCanonical_true_whenAllCanonical`, `startupFails_whenEnforcedAndTenantLegacy` (assert the exception message names tenant and domain).
- [ ] **Step 2: Run** `./mvnw -q -Dtest=OwnershipCleanupReadinessTest test`; expected FAIL (class missing).
- [ ] **Step 3: Implement** reading per-tenant domain state through the existing authority service; flag defaults `false`.
- [ ] **Step 4: Run tests; expected PASS. Commit** `feat(ownership): cleanup readiness guard`.

## Task 2: Remove readers (frontend first, then backend)

**Files:** Modify the Frontend and Finding-reader rows of the ledger; tests alongside.

**Interfaces:**
- Consumes: canonical envelope fields already served by `OwnershipReadAdapter` (`ownerTeamId`, `ownerTeamName`, `ownershipStatus`, `authorityState`).
- Produces: API responses without `ownerGroup`/`supportGroup`; filters accept only `ownerTeamId`/ownership status.

- [ ] **Step 1: Failing contract tests.** Frontend: update `api/findings-contract.test.ts` to assert no `ownerGroup` key in the request or response types. Backend: add `FindingsFilterRejectsOwnerGroupTest` asserting a request with `ownerGroup` returns 400 with code `OWNER_GROUP_REMOVED`.
- [ ] **Step 2: Run** `npx vitest run src/api/findings-contract.test.ts` and the backend test; expected FAIL.
- [ ] **Step 3: Frontend.** Remove owner-group columns, edit controls and free-text filters in the seven pages and `features/*` listed; delete `ownerGroup` from types and fixtures; saved-queue loader drops a stored `ownerGroup` key and shows a "filter removed" notice (Review Focus 2).
- [ ] **Step 4: Backend readers.** Remove `ownerGroup` from the finding/host/CVE DTOs and from `FindingFilterSpecifications` and projection queries; keep reads from the effective-owner join.
- [ ] **Step 5: Run** `npx tsc --noEmit && npx vitest run` and `./mvnw -q test`; expected PASS. Run the scan; remaining hits must be only writers, storage and compat.
- [ ] **Step 6: Commit per layer** (`refactor(ownership): remove ownerGroup from frontend`, then backend).

## Task 3: Remove writers and the rule engine

**Files:** the Legacy rule engine, Finding writers, CI/CMDB writers, Campaign/ticket text and Demo data rows of the ledger.

**Interfaces:**
- Consumes: Task 2 contracts.
- Produces: no code path writes `owner_group`, `findings.owner_group`, `support_group` (except as ServiceNow claim evidence) or `ownership_rules`.

- [ ] **Step 1: Failing test** `NoLegacyOwnerWritersArchTest` (ArchUnit or a source-grep test) asserting no class outside the allow-list references `ownership_rules` or writes `owner_group`; expected FAIL.
- [ ] **Step 2: Delete** the rule engine (controller, service, repository, entity, DTOs, route registration, authorization-matrix entries) and its frontend page if any.
- [ ] **Step 3: Remove writers** in `FindingWorkflowService`/`Facade` (`ownerGroup` field), `FindingCorrelationMutationService`, `CiResolutionService`, `CmdbInventoryIngestionRunner`, `SoftwareIdentityMetadataService` and the campaign/ticket free-text owner inputs. `JiraTicketingProvider`/`ServiceNowIncidentService` keep the routed group text.
- [ ] **Step 4: Demo data.** Rewrite `CustomerDemoDatasetService` to seed teams/claims through the canonical services; delete demo suppression rules that use ownership text (MVP §6.14).
- [ ] **Step 5: Run** full backend unit and the PostgreSQL ITs; expected PASS (arch test now green). Commit `refactor(ownership): remove legacy owner writers and rule engine`.

## Task 4: AI Grid legacy owner path (only after AI_GRID is CANONICAL)

**Files:** AI Grid rows of the ledger; `TM/` untouched here.

- [ ] **Step 1: Failing test** `AiGridHasNoIndependentOwnerStateTest` asserting `AiGridOwnerAuthority` and owner-history reads are gone and `PUT /ai-artifacts/{id}/owner` writes a manual claim through the common flow.
- [ ] **Step 2: Remove** `AiGridOwnerAuthority`, owner-history storage reads and `ownership_rules` use in `AiGridOwnershipService`; route `AiOwnershipReadService` to effective assignments only.
- [ ] **Step 3: Run** AI Grid unit and ITs; expected PASS. Commit.

## Task 5: Remove compatibility adapter, LEGACY branches and flags

**Files:** `B/service/ownership/OwnershipReadAdapter.java`, `OwnershipCutoverService.java`, `application*.yml` (`app.ownership.read-waves.*`, per-domain flags), `LEGACY_PENDING_MIGRATION` in `types/ownership.ts` and the authority-state bucket in mixed lists.

- [ ] **Step 1: Failing test** `ReadAdapterAlwaysCanonicalTest`: with no flags configured every read returns the canonical envelope and never `LEGACY_PENDING_MIGRATION`.
- [ ] **Step 2: Remove** the LEGACY/DARK branch, the read-wave properties and the authority-state bucket (MVP §15.4 last bullet). Keep the domain state table only if the cutover audit history is still needed; otherwise schedule it into V91.
- [ ] **Step 3: Enable** `app.ownership.cleanup.enforce=true` by default in `application-prod.yml`.
- [ ] **Step 4: Run** backend and frontend suites plus the browser ownership specs; expected PASS. Commit.

## Task 6: Contract migration V91 (irreversible, needs explicit sign-off first)

**Files:**
- Create: `TM/V91__ownership_contract_cleanup.sql`
- Modify: `TenantSchemaCompatibility`, `application.yml`, `application-prod.yml`, `BT/.../MigrationCatalogTest.java` (all to 91)
- Test: `BT/.../OwnershipContractCleanupPostgresIntegrationTest.java`

**Interfaces:**
- Produces: tenant schema without `ownership_rules`, `findings.owner_group` (and its projection column/index), obsolete AI Grid owner columns/history, free-text campaign/ticket owner columns. Every drop uses `IF EXISTS`.

- [ ] **Step 1: Failing IT** `populatedTenantAtV90UpgradesToV91` (seed a populated V90 tenant, migrate, assert rows survive, effective-owner view still resolves, dropped objects absent) and `v91AppliesToClonedTenantWithoutOptionalObjects`.
- [ ] **Step 2: Run** the IT; expected FAIL.
- [ ] **Step 3: Write V91** dropping dependent indexes/views first, then columns/tables; recreate any view that referenced a dropped column.
- [ ] **Step 4: Obtain your written go decision** (this step is the point of no return), then run the IT; expected PASS. Run the full gates. Commit.

## Task 7: Final verification and evidence

- [ ] **Step 1:** `scripts/ownership-legacy-scan.sh` exits 0 with an empty allow-list except historical migrations.
- [ ] **Step 2:** Full backend unit + PostgreSQL ITs, frontend `tsc`, vitest, and browser gates all pass on the final tip (the Release 3 tip never re-ran these).
- [ ] **Step 3:** Update the MVP plan's Implementation status, `CLAUDE.md` and `backend/CLAUDE.md` migration head lines, and the qualification doc with evidence.

## Self-review notes

- Spec coverage: §15.5 bullets map to Tasks 3 (rules, entities, free-text fields), 4 (AI Grid), 5 (adapter, flags), 6 (storage); §16.7 scale/pen-test/restore exercises are Release 3 OPEN items and are gated in Task 0, not re-planned here.
- Open question for you: Task 0 Step 1 gate is currently false (pilot all-LEGACY). Stage 2 code removal can only start after the canary tenant is CANONICAL on all three domains.
