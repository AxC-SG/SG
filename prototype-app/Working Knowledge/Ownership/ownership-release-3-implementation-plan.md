# Ownership Release 3 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver plan §16.6: Entra and Okta directory sync, AI Grid on the common ownership model, the CVE workbench
ownership workflow, one exception and false-positive lifecycle for every finding kind, a routing preview hash on every CVE
ticket caller, and the final consumer wave. The legacy paths keep working until each domain and read wave is switched.

**Architecture:** Six workstreams (A to F) on the existing single-writer ownership services. Every new behavior is
dispatched through `OwnershipAuthorityService` (per domain) and `OwnershipReadAdapter` (per read wave), so the same
build serves an all-LEGACY pilot and a CORE-canonical tenant. Schema changes are additive, forward-only tenant
migrations. There is no live customer: all tenant data is disposable test data, so legacy data is not migrated.
Test and demo data that no longer fits is deleted and reseeded (MVP §15.2: "Reseed demo data using new
identity/team/claim APIs").

**Tech Stack:** Java 17, Spring Boot 4.1.2, JdbcTemplate/JPA, Flyway (platform and tenant lines), PostgreSQL ITs
(Failsafe), `MockRestServiceServer`; React 19, TypeScript, Vite, Vitest, TanStack Query.

**Spec:** [ownership-release-3-plan.md](ownership-release-3-plan.md), governed by the whole of
[ownership-capability-mvp-plan.md](ownership-capability-mvp-plan.md) (§1–§22) and
[ownership-phase-0b-contracts.md](../../docs/ownership/ownership-phase-0b-contracts.md) §1 and §4.9. Where this plan and the MVP plan
disagree, the MVP plan wins unless T0.1 records an approved deviation. The table at the end of this document maps every
Release 3 requirement in the MVP plan to its task.

Paths are relative to `prototype-app/`. `B` = `backend/src/main/java/com/prototype/vulnwatch`,
`BT` = `backend/src/test/java/com/prototype/vulnwatch`, `TM` = `backend/src/main/resources/db/migration/tenant`,
`F` = `frontend/src`.

## Decisions this plan assumes

The spec leaves seven decisions open. This plan builds on the recommended answers. Task T0.1 records them for
approval, and **no task after T0.1 starts until they are approved**. Where a different answer changes a task, the
task says so.

| # | Assumed decision | Tasks affected if it changes |
|---|---|---|
| D1 | **Approved by the user, November 23, 2026,** with these terms: deployed and pilot tenants stay LEGACY until the KMS tenant-key wrapper exists and the Release 2 block is cleared; local and test tenants are switched to canonical as each workstream lands, so the new paths are exercised; cleanup (§16.7) is its own short phase right after Release 3. The pilot keeps every domain LEGACY with read waves off. Everything is built dark and behind authority checks. | None (the code dispatches either way); only the enablement runbook changes |
| D2 | **Approved by the user, November 23, 2026.** A false positive is `findings.exception_type = FALSE_POSITIVE` on status SUPPRESSED. No new status value. | B1–B7 |
| D3 | **Approved by the user, November 23, 2026.** Entra and Okta produce identities, groups and team membership. They produce no ownership claims in Release 3. **This departs from the MVP plan:** §6.8 lists "Entra/Okta: explicitly configured ownership attribute/group only, optional enrichment" and §6.9 gives it priority 6. Neither section says which subject such a claim would target, and §2 does not require it. T0.1 must record the deviation, or define the subject and add a task D6. | D1–D5 (and a D6 if the deviation is rejected) |
| D4 | Legacy AI Grid owner rows are dropped as §6.12 says. They are not converted or exported, because all data is disposable test data. | None |
| D5 | **Approved by the user, November 23, 2026.** AI-BOM VULNERABILITY findings stay in the CORE domain. This fits §6.11, where VULNERABILITY findings target an asset or occurrence. The AI-BOM resource itself shows the ownership of its linked AI artifact (§6.12, §9.5), and a declared resource with no `linked_artifact_id` shows Unowned with the reason "not linked to an AI artifact". | E2, F1 |
| D6 | No unattended server mode. The Configurations rule run previews each CVE, creates tickets with the hash when every finding routes, and skips and reports the CVE otherwise. | A4 |
| D7 | **Approved by the user, November 23, 2026.** Migrations are named by symbol (`M-EXC`, `M-AI`, `M-INV`, `M-PROJ`, `P-QUEUE`) and get their numbers when they merge, after the hardening branch has settled. | All migration tasks |

## Global Constraints

- **Migrations:**
  - Migrations are append-only. Never edit, rename or delete an applied file.
  - Tenant files start with `-- migration-guard: tenant-only`; platform files start with
    `-- migration-guard: platform-only`.
  - A new tenant head updates `TenantSchemaCompatibility`, `application.yml`, `application-prod.yml` and
    `MigrationCatalogTest` together.
  - Check with the user before taking any migration number.
- **Testing:**
  - PostgreSQL ITs use `@PostgresIntegrationTest` or `@PostgresControllerIntegrationTest`. Never mock the database.
  - ITs run only against a disposable local PostgreSQL (`localhost:5432`, `vulnwatch_it_*`), and never two IT runs at
    once.
  - Every new external HTTP call has a `MockRestServiceServer` contract test.
- **Single writers** stay single:
  - `OwnershipSubjectService`, `OwnershipClaimService`, `OwnershipResolutionService`, `DirectoryService`,
    `GroupTeamMappingService` and `CanonicalSuppressionMutationService`.
  - `FindingSubjectAdapterRegistry` is the only writer of `findings.ownership_subject_id`.
  - `CampaignLedger` is the only writer of `campaign_findings`.
- **PII:** directory PII is written only through `TenantDataCipher`. Writes fail with 503 when the tenant key is not
  ready.
- **Flags:** every new flag defaults to off.
  - New flags: `app.ownership.entra.directory-enabled`, `app.ownership.okta.directory-enabled`,
    `app.ownership.ai-grid.producer-enabled`, `app.ownership.read-waves.ai`.
- **Done**, per CLAUDE.md:
  - a test exercises the changed path;
  - no new lint or `tsc` warnings;
  - the CI gates pass (lint, typecheck, build, `test:coverage`, JaCoCo, SpotBugs, Failsafe);
  - UI changes follow the UI 2.0 standard and carry a screenshot.
- **Frontend:** run `npm install` in `frontend/` before any frontend command.
- **Git:**
  - Commits go on `feat/ownership-release-3`.
  - Commit messages are imperative and at most 72 characters, ending with
    `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
  - No push, no PR and no AWS or Vercel actions without the user's explicit approval.
- **Authorization:** every new endpoint uses `@PreAuthorize("@ownershipAuthorization.can(...)")` or the role checks
  already used in its controller. Each one gets an authorization-matrix row and a controller IT with at least one
  denied case.
  - Roles follow MVP §5: setting the CVE lead or coordinator and exporting notifications are TENANT_ADMIN and
    SECURITY_ANALYST; overriding ticket routing is TENANT_ADMIN, INVENTORY_ADMIN and SECURITY_ANALYST with a reason;
    configuring Entra or Okta is TENANT_ADMIN only.
- **Tenant isolation (MVP §11):**
  - A wrong-tenant ID returns 404.
  - Every new table has non-null `tenant_id`, FORCE RLS and tenant-inclusive FKs.
  - Every new scheduled job fails closed without an explicit tenant context, and each such job gets a test proving it
    (§11 tests 4 and 10).
- **Audit and logs (MVP §10.2):** audit payloads, metrics and logs never carry secrets, raw emails, recipient addresses,
  exception justification or compensating-control text. They carry references and counts only.
- **Exports (MVP §10.4):** every CSV or text export escapes values that begin with `=`, `+`, `-` or `@`. It is
  bounded, role-gated, tenant-scoped and audited.
- **Connectors (MVP §10.3):** redirects are disabled, and every paging link is revalidated against the source's
  validated host. TLS verification is mandatory. Required OAuth scopes are written in the setup documentation.
- **Idempotency (MVP §8.4):** new mutation endpoints that can be replayed take an idempotency key or a bound preview
  or report hash.

**Commands**
- Backend unit test: `cd backend && mvn test -Dtest=<Class>`
- Backend IT: `cd backend && mvn -Ppostgres-it verify -Dit.test=<Class>`
- Frontend test: `cd frontend && npx vitest run <path>`
- Full frontend gates: `npm run lint && npm run typecheck && npm run build && npm run test:coverage`

## Review Focus

These are the five cases most likely to hurt a user that the spec implies but no task would otherwise test. Each one
has an owning test.

1. **Preview and create see different findings.** A bulk CVE ticket whose create call sends other component IDs than
   its preview must get a 409 `TICKET_ROUTING_CHANGED` with a fresh preview. It must never create tickets for the
   unpreviewed set. Test: Task A1, `createWithDifferentComponentIdsThanPreviewReturns409`.
2. **A selection mixes finding kinds or domains.** For example, a VULNERABILITY finding in a canonical CORE domain
   alongside an AI_POSTURE finding in a LEGACY AI_GRID domain. Expected: preview reports `canonical=false` for the whole
   request and the legacy path applies; no finding is half-routed. Test: Task A1, `mixedDomainSelectionUsesLegacyPath`.
3. **Graph rejects the delta link partway through a run (410).** No person, group or membership is deactivated until
   the full resync completes without a page error. Test: Task D3, `deltaResetMidRunDeactivatesNothingUntilResyncCompletes`.
4. **The owner changes while a finding is a false positive.** The exception type and expiry are unchanged. The
   current owner shows the new team, and the owner at decision keeps the old one. Test: Task B3,
   `ownerChangeAfterFalsePositiveKeepsExceptionAndSnapshot`.
5. **AI relationships contain a cycle or a chain deeper than 6.** Registration skips the edge that would close the
   cycle or exceed the depth, raises one review item and still registers every subject. Test: Task E1,
   `cyclicContainsEdgeIsSkippedAndReported`.

---

## Workstream 0: Gate

### Task T0.1: Phase-0C contract and decision record

**Files:**
- Create: `Working Knowledge/Ownership/ownership-phase-0c-contracts.md`
- Modify: `Working Knowledge/Ownership/ownership-capability-mvp-plan.md` (Implementation status: "Release 3: in
  progress", with a link)

**Interfaces:**
- Produces: the approved decisions D1–D7, the migration symbols and the API shapes named in this plan.

- [ ] **Step 1:** Write sections §1 (Entra and Okta, mirroring phase-0B §1.1–§1.10), §2 (AI subjects, adapter,
  producer and switch), §3 (exception model), §4 (investigation storage and evidence) and §5 (the ticket per-batch
  override). Copy the field names and signatures from this plan's Interfaces blocks.
- [ ] **Step 2:** Mark each of D1–D7 as `PROPOSED` with the reason and the alternative.
- [ ] **Step 3:** Get the user's approval of D1–D7 and of the migration numbers. Record the date and the approver.
- [ ] **Step 4:** Commit: `docs: add ownership phase-0C contracts for Release 3`.

---

## Workstream A: Routing preview hash on every CVE ticket caller (spec Part 5)

### Task A1: Per-batch override in ticket routing

**Files:**
- Modify: `B/ticketing/TicketRoutingService.java`. It changes in `Choice` (:57), the batching block in `plan`
  (:186–:215) and the digest (:270–:280).
- Modify: `B/dto/CreateServiceNowIncidentRequest.java`, the ticket preview request DTO used by
  `B/controller/FindingTicketController.java:70`, and the request DTO behind `POST /api/findings/{id}/ticket`.
- Test: `BT/ticketing/TicketRoutingPostgresIntegrationTest.java`

**Interfaces:**
- Produces:
  ```java
  public record BatchOverride(String assignmentGroup, String reason) { }
  public record Choice(String selectedAssignmentGroup, String assignmentGroupOverride, String overrideReason,
                       Map<String, BatchOverride> batchOverrides) {
      public static Choice none();                        // batchOverrides = Map.of()
      public static String batchKey(String bucket, UUID teamId); // "TEAM:<uuid>", "UNOWNED", "CONFLICT"
  }
  ```
- JSON field on all three request DTOs: `batchOverrides: { "<batchKey>": { "assignmentGroup": "...", "reason": "..." } }`.
- **Rules:**
  - A request-wide override (`assignmentGroupOverride`) and `batchOverrides` are mutually exclusive. Sending both is a
    400.
  - An overridden batch keeps its own bucket and team and gets `routingSource = OVERRIDE`.
  - The key `CONFLICT` turns the conflict findings into one OVERRIDE batch.
  - The reason is required, at most 500 characters (`MAX_OVERRIDE_REASON`), and goes into each finding's audit row.
  - The digest adds one line per entry, sorted by key: `O|<key>|<group>`.

- [ ] **Step 1: Write the failing ITs** in `TicketRoutingPostgresIntegrationTest`:
  - `perBatchOverrideRoutesOnlyThatTeam`: two OWNED teams, override `TEAM:<a>`. Expect two batches: team a with the
    overridden group and `OVERRIDE`, team b with `TEAM_MAPPING`.
  - `conflictBatchOverrideRoutesConflictFindings`: one CONFLICT finding with override `CONFLICT`. Expect one OVERRIDE
    batch and `unroutable` empty.
  - `batchOverrideWithoutReasonIs400` and `requestAndBatchOverrideTogetherIs400`.
  - `hashBindsBatchOverrides`: preview with override X, create with override Y. Expect `RoutingChangedException`.
  - `createWithDifferentComponentIdsThanPreviewReturns409` (Review Focus 1). Preview `previewForCve(cve, [c1, c2])`
    and create with `[c1]`. Expect a 409 `TICKET_ROUTING_CHANGED` whose body carries a preview, and zero tickets.
  - `mixedDomainSelectionUsesLegacyPath` (Review Focus 2). CORE is CANONICAL with the tickets wave on, plus one
    AI_POSTURE finding. Expect `preview.canonical() == false` and the routing hash to be null.
- [ ] **Step 2: Run them and confirm they fail.**
  `mvn -Ppostgres-it verify -Dit.test=TicketRoutingPostgresIntegrationTest` fails: the constructor of `Choice` does not
  match.
- [ ] **Step 3: Implement** the `Choice` change, the batching rules and the digest lines. Update every `new Choice(...)`
  call site, using an empty map where there is no override.
- [ ] **Step 4: Run the IT class and `mvn test -Dtest=TicketingServiceTest`.** Both pass.
- [ ] **Step 5: Commit:** `feat: route ticket overrides per batch`.

### Task A2: Shared CVE ticket routing dialog

**Files:**
- Create: `F/features/findings/CveTicketRoutingDialog.tsx`
- Create: `F/features/findings/useCveTicketRouting.ts`
- Create: `F/features/findings/CveTicketRoutingDialog.test.tsx`
- Modify: `F/features/cve-workbench/types.ts:508-535`. Add `routingHash?`, `selectedAssignmentGroup?`,
  `assignmentGroupOverride?`, `overrideReason?` and `batchOverrides?` to `CreateServiceNowIncidentRequest`.
- Modify: `F/features/connect/types.ts:256`. Add `batchOverrides?` to `TicketPreviewRequest`.

**Interfaces:**
- Consumes: `api.previewTickets` (`F/api/client.ts:2884`), `cveWorkbenchApi.createCveTickets`
  (`F/features/cve-workbench/api.ts:230`), `ticketRoutingChangedPreview` (`F/api/client.ts:984`) and
  `routingSourceLabel` (`F/features/findings/ticketRouting.ts`).
- Produces:
  ```ts
  export type CveTicketTarget = { cveId: string; componentIds: string[]; base: Omit<CreateServiceNowIncidentRequest, 'routingHash'> };
  export function useCveTicketRouting(target: CveTicketTarget): {
    preview: UseQueryResult<TicketPreview>; create: (choice: TicketChoice) => Promise<FindingTicketResponse[]>;
  };
  export function CveTicketRoutingDialog(props: { target: CveTicketTarget; open: boolean; onClose(): void;
    onCreated(tickets: FindingTicketResponse[]): void }): JSX.Element;
  ```
- **Behavior:**
  - When `preview.canonical === false`, the dialog shows the existing group selection and creates without a hash (the
    legacy path).
  - When canonical, it shows one row per batch (team, group, routing source, count), the unroutable findings and their
    reasons, and the excluded count. Each batch has an Override control that requires a reason.
  - A 409 replaces the preview and shows "Routing changed; review and confirm again".

- [ ] **Step 1: Write the failing tests:**
  - `rendersOneRowPerBatchWhenCanonical`
  - `sendsRoutingHashAndBatchOverridesOnCreate`: assert the create payload equals
    `{...base, componentIds, routingHash: 'h1', batchOverrides: {'TEAM:t1': {...}}}`
  - `legacyPreviewCreatesWithoutHash`
  - `routingChangedReplacesPreviewAndBlocksCreate`
  - `overrideRequiresReason`
- [ ] **Step 2:** `npx vitest run src/features/findings/CveTicketRoutingDialog.test.tsx` fails because the module is
  missing.
- [ ] **Step 3: Implement.** Use the UI 2.0 dialog primitives already used by `FindingTicketDialog.tsx`. Don't add new
  CSS primitives.
- [ ] **Step 4:** The tests pass, and `npm run typecheck` is clean.
- [ ] **Step 5: Commit:** `feat: add shared CVE ticket routing dialog`.

### Task A3: Findings bulk action and Finding detail use the routing dialog

**Files:**
- Modify: `F/pages/FindingsPage.tsx:723-743`. Replace the bulk `createServiceNowIncident` loop with one
  `CveTicketRoutingDialog` per CVE, opened one after another, and drop the `f.ownerGroup` group seed at :988.
- Modify: `F/pages/FindingDetailPage.tsx:503-526`. Remove the "+ Create Incident" modal; the button at :742 opens
  `FindingTicketDialog`, the hash-sending path already used at :770.
- Test: `F/pages/FindingsPage.test.tsx`, `F/pages/FindingDetailPage.test.tsx`

**Interfaces:**
- Consumes: `CveTicketRoutingDialog` (A2) and `FindingTicketDialog` (existing).
- The bulk action groups the selected findings by `cveId`. `componentIds` are exactly the selected findings'
  component IDs.

- [ ] **Step 1: Write the failing tests:**
  - `bulkTicketPreviewsEachCveWithSelectedComponents`: two CVEs. Assert that `previewTickets` is called twice with the
    exact component sets.
  - `findingDetailCreateIncidentOpensRoutingDialog`
- [ ] **Step 2:** Run the two files; both fail.
- [ ] **Step 3: Implement.** Delete the dead modal state.
- [ ] **Step 4:** The tests pass, and lint and typecheck are clean.
- [ ] **Step 5: Commit:** `feat: preview ticket routing from findings screens`.

### Task A4: Vuln Repo CVE assets and Configurations rule run send the hash

**Files:**
- Modify: `F/pages/VulnRepoCveAssetsPage.tsx:331-352`. Use `CveTicketRoutingDialog`. "Assign by support group"
  becomes the legacy-only selection and is hidden when the preview is canonical.
- Modify: `F/pages/ConfigurationsPage.tsx:3081-3112`. For each CVE, call `previewTickets({cveId, componentIds})`:
  - If `canonical && unroutable.length === 0`, create with `routingHash`.
  - If canonical with any unroutable finding, skip the CVE, add one to `totalSkipped`, and record
    `"<cve>: <n> findings need routing (conflict or no group)"` in `cveErrors`.
  - If not canonical, keep the current behavior.
- Test: `F/pages/VulnRepoCveAssetsPage.test.tsx`, `F/pages/ConfigurationsPage.test.tsx`

- [ ] **Step 1: Write the failing tests:**
  - `cveAssetsTicketUsesRoutingDialog`
  - `ruleRunCreatesWithHashWhenAllRoutable`
  - `ruleRunSkipsAndReportsCveWithUnroutable`: assert no create call, the skip count is 1 and the error text matches.
  - `ruleRunLegacyPreviewKeepsCurrentPayload`
- [ ] **Step 2:** Run both files; the tests fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** The tests pass. Run the full frontend gates.
- [ ] **Step 5: Commit:** `feat: send routing hash from CVE assets and rule runs`.

---

## Workstream B: Exceptions and false positives (spec Part 4)

### Task B1: Exception type on findings and in the outcome classifier

**Files:**
- Create: `TM/V<M-EXC>__finding_exception_model.sql`. This migration also carries B2's table and B5's columns, so B1,
  B2 and B5 ship one migration. If they must ship separately, ask the user for the extra numbers.
- Create: `B/domain/FindingExceptionType.java`
- Modify: `B/domain/Finding.java` (field `exceptionType`)
- Modify: `B/service/CanonicalSuppressionMutationService.java:30`
- Modify: `B/service/CampaignOutcomeClassifier.java:34-70`
- Modify the four schema-head files: `TenantSchemaCompatibility`, `application.yml`, `application-prod.yml`,
  `BT/migration/MigrationCatalogTest.java`
- Test: `BT/service/CampaignOutcomeClassifierTest.java`, `BT/CanonicalSuppressionBoundaryTest.java`
- Test: new `BT/service/FindingExceptionModelPostgresIntegrationTest.java`

**Interfaces:**
- SQL for `findings`:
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
- `clearMetadata` and `reopen` set `exceptionType = null`. `copySuppression` copies it.
- Classifier: `classify(status, closedReason, exceptionType, campaignExcepted, reopenedSinceAdd)` gives:
  - SUPPRESSED with FALSE_POSITIVE → `Outcome.FALSE_POSITIVE`
  - SUPPRESSED with ACCEPTED_RISK → `Outcome.ACCEPTED_RISK`
  - any other SUPPRESSED → `Outcome.SUPPRESSED`
  - the closed `MANUAL_FALSE_POSITIVE` and `MANUAL_ACCEPTED_RISK` reasons still map as they do today
  - `sql(...)` gains the `exceptionType` column expression, and both forms stay equivalent.
- Update every `classify` and `sql` caller (`CampaignLedger`, `CampaignService`).

- [ ] **Step 1: Write the failing tests:**
  - `CampaignOutcomeClassifierTest.suppressedFalsePositiveIsFalsePositive`
  - `CampaignOutcomeClassifierTest.suppressedAcceptedRiskIsAcceptedRisk`
  - `CampaignOutcomeClassifierTest.nullTypeIsSuppressed`
  - `CampaignOutcomeClassifierTest.sqlAndJavaAgreeForEveryCombination`, a table over status × reason × type
  - `FindingExceptionModelPostgresIntegrationTest.exceptionTypeRequiresSuppressedStatus`: an UPDATE setting the type on
    an OPEN finding violates the check
  - `FindingExceptionModelPostgresIntegrationTest.reopenClearsExceptionType`
  - `FindingExceptionModelPostgresIntegrationTest.campaignFalsePositiveBucketCountsFalsePositive`: this goes through
    `CampaignLedger` buckets
  - `MigrationCatalogTest` expects the new head.
- [ ] **Step 2:** Run them. The unit tests fail on compilation and the ITs fail on the missing column.
- [ ] **Step 3: Implement** the migration, the enum, the entity, the mutation service and the classifier.
- [ ] **Step 4:** Run `mvn test -Dtest='CampaignOutcomeClassifierTest,CanonicalSuppressionBoundaryTest,MigrationCatalogTest'`
  and `mvn -Ppostgres-it verify -Dit.test=FindingExceptionModelPostgresIntegrationTest`. They pass.
- [ ] **Step 5: Commit:** `feat: type finding exceptions and classify false positives`.

### Task B2: One exception policy for every finding kind

**Files:**
- Modify: `TM/V<M-EXC>__finding_exception_model.sql`, which is still unmerged and so still editable.
- Create: `B/service/FindingExceptionPolicyService.java`
- Modify: `B/service/CryptoSuppressionPolicyGuard.java`. It becomes a thin delegate that keeps its public methods.
- Modify: `B/service/FindingSuppressionRequestService.java:63-68` (remove the CRYPTO-only guard), `:149-162`
- Modify: the `FindingSuppressionRequestCreate` DTO (add `exceptionType`)
- Test: `BT/service/FindingSuppressionRequestServiceTest.java`
- Test: new `BT/service/FindingExceptionPolicyPostgresIntegrationTest.java`

**Interfaces:**
- SQL: table `finding_exception_policy`:
  - `tenant_id uuid NOT NULL`
  - `finding_kind varchar(24)`
  - `severity varchar(16)`, CHECK `IN ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')`
  - `max_days int`, CHECK `1..365`
  - `request_required boolean`
  - `distinct_approver boolean`
  - `updated_by`, `updated_at`
  - PK `(tenant_id, finding_kind, severity)`, FORCE RLS, `tenant_isolation` policy
- SQL: `finding_suppression_requests` gets `exception_type varchar(24) NOT NULL DEFAULT 'DEFERRED'`, with the same
  value check as `findings`.
- Java:
  ```java
  public record ExceptionPolicy(int maxDays, boolean requestRequired, boolean distinctApprover) { }
  public ExceptionPolicy policyFor(Finding finding);          // row, else default below
  public void check(Finding finding, FindingExceptionType type, Instant until, SuppressionMutationSource source);
  ```
- **Defaults when there is no row:**
  - CRYPTO uses `cbom_tenant_settings`, with today's exact rules: critical and unknown severity require a request,
    and the different-approver setting applies.
  - Every other kind: `maxDays = 365`, `requestRequired = false`, `distinctApprover = false`.
- **Per type:**
  - ACCEPTED_RISK requires a finite `until` of at most `maxDays` and a non-blank compensating control.
  - FALSE_POSITIVE allows a null `until`.
  - DEFERRED requires `until`, except for CRYPTO, which follows today's rule.

- [ ] **Step 1: Write the failing tests:**
  - `vulnerabilityFindingAcceptsSuppressionRequest`: today this throws "only required for CRYPTO findings".
  - `cryptoRulesUnchanged`: port every existing CRYPTO case unchanged.
  - `acceptedRiskWithoutExpiryRejected`
  - `acceptedRiskWithoutCompensatingControlRejected`
  - `falsePositiveWithoutExpiryAllowed`
  - `policyRowOverridesDefault`: a VULNERABILITY CRITICAL row with `requestRequired = true` makes a direct suppression
    a 409.
  - `approvedRequestAppliesItsExceptionType`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.** The decide path calls `CanonicalSuppressionMutationService.suppress` with the request's
  `exceptionType`.
- [ ] **Step 4:** `FindingSuppressionRequestServiceTest`, the new IT and `FindingSuppressionOwnerSnapshotPostgresIntegrationTest`
  all pass.
- [ ] **Step 5: Commit:** `feat: apply one exception policy to every finding kind`.

### Task B3: Workflow API carries exception type and decision state

**Files:**
- Modify: `B/dto/FindingWorkflowUpdateRequest.java`. Add `String exceptionType`, `String decisionState` and
  `String compensatingControl`.
- Modify: `B/service/FindingWorkflowService.java:192-241`
- Modify: the bulk workflow path in `B/controller/FindingController.java:273`
- Modify: `B/service/CanonicalSuppressionMutationService.java`. The event records `exception_type` and the owner
  snapshot.
- Test: `BT/service/FindingWorkflowServiceTest.java`
- Test: new `BT/controller/FindingExceptionWorkflowControllerPostgresIntegrationTest.java`

**Interfaces:**
- `status=SUPPRESSED` with `exceptionType` in {DEFERRED, FALSE_POSITIVE, ACCEPTED_RISK} routes through
  `FindingExceptionPolicyService.check`. A missing `exceptionType` means DEFERRED.
- `decisionState` is validated against `FindingDecisionState` and written. UNDER_INVESTIGATION keeps status OPEN.
- The SUPPRESSED event row gets `owner_team_id` and `ownership_assignment_id` from `CampaignLedger.ownerNow`, the read
  that suppression requests already use. V23 added these columns to `finding_events`.

- [ ] **Step 1: Write the failing tests:**
  - `underInvestigationSetsDecisionState`. This is the regression test for the defect: assert
    `decision_state == UNDER_INVESTIGATION` and `status == OPEN`.
  - `falsePositiveSetsTypeNotReasonPrefix`
  - `acceptedRiskRequiresExpiryAndControl` (400)
  - `suppressionEventRecordsOwnerSnapshotWhenCanonical`
  - `ownerChangeAfterFalsePositiveKeepsExceptionAndSnapshot` (Review Focus 4)
  - `suppressionEventRecordsNullOwnerWhenLegacy`
  - `analystDeniedWhenPolicyRequiresRequest` (409)
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `fix: honor decision state and exception type in workflow updates`.

### Task B5: Campaign exceptions get a status check, expiry and paging

**Files:**
- Modify: `TM/V<M-EXC>__finding_exception_model.sql`. Add a data guard and the new columns to `campaign_exceptions`.
- Modify: `B/service/CampaignService.java:700-760`
- Create: `B/service/CampaignExceptionExpiryJob.java` (every 15 minutes, UTC, skipped on `api` and `schema-migrator`
  nodes)
- Modify: `F/features/campaigns/CampaignExceptionForm.tsx:18,48`. Replace the fixed `limit: 200` with server search
  plus cursor paging over campaign members.
- Test: new `BT/service/CampaignExceptionLifecyclePostgresIntegrationTest.java`,
  `F/features/campaigns/CampaignExceptionForm.test.tsx`

**Interfaces:**
- **SQL:**
  - The guard runs first:
    `DO $$ BEGIN IF EXISTS (SELECT 1 FROM campaign_exceptions WHERE status NOT IN ('PENDING_DECISION','APPROVED','REJECTED','EXPIRED')) THEN RAISE EXCEPTION 'campaign_exceptions has unknown status values; run the B5 data check'; END IF; END $$;`
  - Then add `CHECK (status IN (...))` and `expires_at timestamptz NULL`.
- **Test data:** if a lab or test tenant has unknown status values, the guard stops the migration. The fix is to delete
  and reseed that test data. The migration is never edited.
- **Java:** `addException` accepts `expiresAt`, which must be in the future. The job sets APPROVED rows with
  `expires_at < now()` to EXPIRED and writes a campaign event. The classifier already treats only APPROVED as excepted.
- **Frontend:** the member picker calls the existing member list endpoint with `q` and `cursor`. It shows "Load more"
  instead of "Showing the first N members".

- [ ] **Step 1: Write the failing tests:**
  - `unknownStatusBlocksMigration`: seed a bad row at the previous head, then migrate; expect the failure.
  - `approvedExceptionExpiresAndMemberReturnsToOpen`
  - `expiryJobWithoutTenantContextFailsClosed` (§11 test 10)
  - `expiresAtInPastRejected`
  - `memberPickerLoadsBeyond200`: 250 mocked members over two pages.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: expire campaign exceptions and page member picker`.

### Task B6: AI false positives go through the common lifecycle

**Files:**
- Modify: `B/aisecurity/service/AiGridApiService.java:664`. The disposition `FALSE_POSITIVE` is accepted only as a
  routing value: it calls the canonical FALSE_POSITIVE suppression on the exposure's AI_EXPOSURE finding and records
  the disposition `REJECTED` with the reason. The DB check (`TM/V1:711`) is unchanged.
- Modify: `B/aisecurity/service/AiSecurityApiService.java:989`. A FALSE_POSITIVE review stays evidence only and is
  unchanged. Add nothing else.
- Modify: `F/pages/AiExposuresPage.tsx:67`; `F/pages/AiFindingDetailPage.tsx:82` (add the "Mark false positive"
  action through `updateFindingWorkflow` with `exceptionType`).
- Test: `BT/aisecurity/...` (the existing AiGridApiService IT, or a new `AiExposureFalsePositivePostgresIntegrationTest`),
  `F/pages/AiExposuresPage.test.tsx`

- [ ] **Step 1: Write the failing tests:**
  - `exposureFalsePositiveSuppressesFindingAsFalsePositive`. This is the regression test: today it returns 400.
  - `exposureFalsePositiveRespectsPolicyRequestRequired`
  - The frontend test `markFalsePositiveSucceeds`.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `fix: commit AI exposure false positives as canonical exceptions`.

### Task B7: Finding screens show typed exceptions

**Files:**
- Modify: `F/pages/FindingDetailPage.tsx:57-65` (label from `exceptionType`, not the reason prefix), `:471-497`,
  `:746-760` (the request flow for any kind when the policy requires it)
- Modify: `F/pages/FindingsPage.tsx:684-704`
- Modify: `F/features/findings/types.ts` (`exceptionType`, `decisionState`)
- Modify: `B/dto/FindingResponse` mapping (`exceptionType`)
- Add: an "Accept risk" action that requires an expiry and a compensating control
- Modify: `B/service/CveDetailQueryFacade.java:974-1002` and `B/service/BomIngestionOrchestrator.java:1177`. The
  unwritten `BomWorkflowStatus` values ACCEPTED_RISK and FALSE_POSITIVE are read from the finding's `exceptionType`
  instead. The enum values stay for stored rows and are documented as legacy.
- Test: `F/pages/FindingDetailPage.test.tsx`, `F/pages/FindingsPage.test.tsx`, and the backend response mapping test

- [ ] **Step 1: Write the failing tests:**
  - `bomWorkflowFalsePositiveComesFromFindingExceptionType` (backend)
  - `labelComesFromExceptionType`
  - `acceptRiskRequiresExpiryAndControl`
  - `nonCryptoRequestFlowShownWhenPolicyRequires`
  - `bulkFalsePositiveSendsExceptionType`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass. Run the full frontend gates and attach a screenshot.
- [ ] **Step 5: Commit:** `feat: show and set typed finding exceptions`.

**B7 additions required by MVP §9.9** (same task, same commit):
- A shared `F/features/findings/ExceptionSummaryPanel.tsx` and `ExceptionStatusBadge.tsx` (§9.15). They show the
  current owner team and status, the owner team at request and at decision (from the snapshot columns written by B3 and
  the existing request snapshots), requester, approver, type, reason, compensating control, rule, expiry and reopen
  status. The panel is used on finding, AI finding and CBOM finding detail.
- Findings list filters: exception type, exception state, suppression rule and expiring soon (default 14 days),
  through `FindingFilterSpecifications` and the projection filters.
- Inventory and host detail show aggregate Open, Suppressed, False positive and Accepted risk counts.
- Additional tests: `panelShowsOwnerAtRequestAndDecisionSeparately`, `expiringSoonFilterReturnsOnlyWithinWindow` (backend
  IT) and `hostDetailShowsExceptionCounts`.

### Task B8: Suppression rules reject ownership predicates

MVP §6.14 and §8.5 forbid ownership predicates in suppression rules. Today `FindingsScoreService:162` exposes
`ASSET.owner` (`asset.owner_team`) to rule conditions, and nothing rejects it.

**Files:**
- Modify: `B/service/SuppressionRuleService.java` (create and update validation)
- Modify: `F/pages/ConfigurationsPage.tsx` (Suppression Rules condition picker: remove the owner fields)
- Test: new `BT/service/SuppressionRuleOwnershipPredicatePostgresIntegrationTest.java`

**Interfaces:**
- Forbidden condition fields: `ASSET.owner`, and any field whose key matches `ownerGroup`, `ownerTeamId`,
  `ownershipStatus`, `supportGroup` or assignee identity.
- A create or update that uses one returns 400 `SUPPRESSION_RULE_OWNERSHIP_PREDICATE`, naming the field.
- **Existing rules:** they are test or demo data. §6.14 allows demo rules that use ownership text to be deleted and
  reseeded. The nightly run skips any stored rule with a forbidden field and logs its rule ID, so a missed test rule
  cannot suppress by owner. No report endpoint is built.
- `FindingsScoreService` still supplies `ASSET.owner` to **scoring** rules, which are not suppression.

- [ ] **Step 1: Write the failing tests:**
  - `createWithAssetOwnerIs400`
  - `updateAddingOwnerFieldIs400`
  - `storedRuleWithOwnerFieldIsSkippedByNightlyRun`
  - `scoringRulesMayStillUseAssetOwner`
  - The frontend test `conditionPickerHasNoOwnerFields`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `fix: reject ownership predicates in suppression rules`.

---

## Workstream C: CVE investigation workbench (spec Part 3)

### Task C1: Lead principal and coordinating team on investigations

**Files:**
- Create: `TM/V<M-INV>__investigation_ownership.sql`. It adds columns to `investigations` and `investigation_runbook`
  and creates the table `investigation_action_evidence` used by C3.
- Modify: `B/domain/Investigation.java`, `B/domain/InvestigationRunbook.java`
- Modify: `B/service/InvestigationService.java:315-329`, `B/service/InvestigationRunbookService.java:81`
- Modify the four schema-head files.
- Test: new `BT/service/InvestigationOwnershipPostgresIntegrationTest.java`

**Interfaces:**
- **SQL:**
  - `investigations`: add `lead_principal_id uuid NULL` and `coordinating_team_id uuid NULL`, each with a
    tenant-inclusive FK (team to `team(tenant_id, id)`).
  - `investigation_runbook`: add `lead_principal_id uuid NULL`.
  - `investigation_action_evidence`: `id`, `tenant_id`, `investigation_id`, `cve_external_id`, `action_type` (CHECK
    `NOTIFY_EXPORT`, `CAMPAIGN_LAUNCH`, `TICKET_BATCH`, `EXCEPTION`), `team_id NULL`, `assignment_ids uuid[]`,
    `finding_count int`, `payload_hash text`, `actor`, `created_at`. FORCE RLS, append-only trigger.
- **Java:** the submit and update requests gain `UUID leadPrincipalId` and `UUID coordinatingTeamId`.
  - The lead must be an ACTIVE tenant membership; otherwise 400.
  - The coordinating team must be an ACTIVE team.
  - `assignedTo` is still accepted for the legacy UI and is left unchanged when `leadPrincipalId` is set.
- **No backfill:** existing `assigned_to` and `lead_analyst` values are test data. They stay as read-only history text.

- **Analyst scope (MVP §5, scope b):** `B/service/ownership/ManualAssignmentService.java:106-112` today allows only
  scope (a), findings assigned to the analyst. Add scope (b): the subject is in the current affected-subject set of a
  CVE investigation whose `lead_principal_id` is the analyst. The server derives the subject set from the investigation
  and never trusts a subject ID sent by the client. The existing 30-day expiry, 100-descendant and 1,000-finding limits
  and the analyst alert are unchanged.

- [ ] **Step 1: Write the failing tests:**
  - `analystLeadMayAssignAffectedSubject`
  - `analystLeadCannotAssignSubjectOutsideInvestigation` (403)
  - `analystNonLeadDenied` (403)
  - `leadFromOtherTenantIs404` (§11 test 12)
  - `leadMustBeActiveMember`
  - `coordinatingTeamIsNotOwnership`: setting it changes no `ownership_assignment` and no finding.
  - `MigrationCatalogTest` at the new head.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: record investigation lead principal and coordinating team`.

### Task C2: CVE ownership coverage endpoint

**Files:**
- Create: `B/service/CveOwnershipCoverageService.java`
- Modify: `B/controller/CveDetailController.java`. Add `GET /{cveId}/ownership-coverage`, open to TENANT_ADMIN,
  SECURITY_ANALYST and READ_ONLY_AUDITOR.
- Modify: `B/service/CveDetailQueryFacade.java:727,888`. `supportGroup` stays on the DTO, renamed in the UI as
  evidence. Nothing authoritative reads it.
- Test: new `BT/service/CveOwnershipCoveragePostgresIntegrationTest.java`

**Interfaces:**
```java
public record CoverageBucket(String bucket /* TEAM|UNOWNED|CONFLICT|PENDING_MIGRATION */, UUID teamId, String teamName,
        int assets, int occurrences, int openFindings, Map<String, Integer> exceptionStates /* outcome -> count */) { }
public record CveOwnershipCoverage(String cveId, boolean canonical, List<CoverageBucket> buckets, int staleCount) { }
public CveOwnershipCoverage coverage(Tenant tenant, String cveId);
```
- It reads through `OwnershipReadAdapter` with the CAMPAIGNS consumer (§15.4 wave 3). It is read-only and does not
  link findings. When the domain is not canonical, every row is PENDING_MIGRATION and carries the legacy label.
- `exceptionStates` uses `CampaignOutcomeClassifier.sql` (B1).

- **SLO (MVP §13):** coverage p95 under 1 second at 100,000 affected occurrences.
  - Measure with a seeded IT and record the `EXPLAIN (ANALYZE, BUFFERS)` output in phase-0C §4.
  - If it misses, add a projection table `cve_ownership_coverage_cache` keyed by `(tenant_id, cve_external_id)`. It
    holds only stable IDs and counts, is refreshed within 60 seconds of ownership propagation, and is reconciled as in
    §12.4 ("Investigation ownership coverage"). That adds a migration to `M-INV`.

- [ ] **Step 1: Write the failing tests:**
  - `coverageAt100kOccurrencesUnderOneSecond`: seeded; asserts p95 over 20 runs.
  - `otherTenantCveCoverageIs404OrEmpty` (§11 test 12)
  - `groupsByTeamIdNotName`: rename a team and expect one bucket.
  - `unownedAndConflictSeparate`
  - `legacyDomainShowsPendingMigrationNotUnowned`
  - `exceptionStatesCounted`
  - `auditorCanReadAnalystOnlyActionsDenied` (controller IT)
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: add CVE ownership coverage by team`.

### Task C3: Server-side notification preview and export with evidence

**Files:**
- Create: `B/service/InvestigationEvidenceService.java`, the only writer of `investigation_action_evidence`
- Create: `B/service/CveNotificationService.java`
- Modify: `B/controller/CveDetailController.java`. Add `POST /{cveId}/notifications/preview` and
  `POST /{cveId}/notifications/export`, both for TENANT_ADMIN and SECURITY_ANALYST.
- Test: new `BT/service/CveNotificationPostgresIntegrationTest.java`

**Interfaces:**
```java
public record NotificationRecipient(UUID teamId, String teamName, String channel /* team notification channel or null */,
        int assets, int openFindings) { }
public record NotificationPreview(List<NotificationRecipient> recipients, int excludedUnowned, int excludedConflict,
        List<UUID> teamsWithoutChannel, String previewHash) { }
public record NotificationExport(String fileName, String contentType /* text/plain */, String body, UUID evidenceId) { }
public NotificationPreview preview(Tenant tenant, String cveId);
public NotificationExport export(Tenant tenant, String cveId, String previewHash); // 409 if coverage changed
public UUID record(String actionType, UUID investigationId, String cveId, UUID teamId, List<UUID> assignmentIds,
        int findingCount, String payloadHash, String actor);  // InvestigationEvidenceService
```
- The export body has the same shape as today's `NotifyGroupsPanel` text. Each export writes one evidence row per
  team and one `audit_events` row.
- Per MVP §10.2, the audit row and the evidence rows hold team IDs, assignment IDs and counts only. They hold no
  channel address and no custom recipient address. A custom recipient appears in the preview only as an encrypted,
  masked reference, labeled "custom (not an owner)".

- [ ] **Step 1: Write the failing tests:**
  - `previewExcludesUnownedAndConflict`
  - `teamWithoutChannelListed`
  - `exportWithStaleHashIs409`
  - `exportWritesEvidencePerTeamAndAudit`
  - `auditHoldsNoRecipientAddress`
  - `otherTenantTeamNotInPreview` (§11 test 12)
  - `evidenceIsAppendOnly`: an UPDATE fails.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: export CVE notifications from canonical teams`.

### Task C4: Manual finding creation stops stamping legacy owner

**Files:**
- Modify: `B/service/FindingWorkflowFacade.java:333,590`. Call `OwnershipRuleService.applyOwnerGroupToFinding` only
  while `OwnershipAuthorityService.stateFor(CORE) == LEGACY`. Then call
  `FindingSubjectAdapterRegistry.linkFindings(List.of(id))`.
- Modify: `B/controller/CveDetailController.java:602-612`. `CreateManualFindingRequest` gains `UUID assigneePrincipalId`,
  which writes `findings.assignee_principal_id` after checking it is an ACTIVE member.
- Test: new `BT/service/ManualFindingOwnershipPostgresIntegrationTest.java`

- [ ] **Step 1: Write the failing tests:**
  - `legacyDomainStillAppliesOwnershipRules`
  - `canonicalDomainLinksSubjectAndLeavesOwnerGroupNull`
  - `assigneeMustBeActiveMember`
  - `assigneeDoesNotChangeOwnership`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: derive manual finding owner from its subject`.

### Task C5: Shared ownership UI components

**Files:**
- Create: `F/features/ownership/ApplicationPrincipalPicker.tsx` (+ `.test.tsx`)
- Create: `F/features/ownership/OwnershipSummaryCard.tsx` (+ `.test.tsx`)
- Create: `F/features/ownership/ManualAssignmentDialog.tsx` (+ `.test.tsx`). It generalizes
  `AssignOccurrenceOwnerDialog.tsx`, which becomes a wrapper around it.
- Modify: `F/api/client.ts`. Add `previewSubjectManualAssignment`, `createSubjectManualAssignment` and
  `revokeSubjectManualAssignment` for `/api/ownership/subjects/{type}/{id}/manual-assignment[/preview|/revoke]`.

**Interfaces:**
```ts
export function ApplicationPrincipalPicker(p: { value: string | null; onChange(id: string | null): void; label: string }): JSX.Element; // active tenant memberships only
export function OwnershipSummaryCard(p: { summary: OwnershipSummary; showPendingMigration?: boolean }): JSX.Element;
export function ManualAssignmentDialog(p: { subjectType: string; subjectId: string; open: boolean; onClose(): void; onAssigned(): void }): JSX.Element; // team + reason, shows preview impact counts before confirm
```

- [ ] **Step 1: Write the failing tests:**
  - `pickerListsOnlyActiveMembers`
  - `summaryCardShowsPendingMigrationDistinctFromUnowned`
  - `dialogRequiresReasonAndShowsImpactBeforeConfirm`
  - `occurrenceDialogStillWorks`: the existing tests are unchanged.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.** Each file stays under 300 lines.
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: add principal picker, ownership card and assignment dialog`.

### Task C6: Campaign preview links findings first

**Files:**
- Modify: `B/service/CampaignService.java:217`. Add `POST /api/campaigns/preview` (writer roles), which calls
  `FindingSubjectAdapterRegistry.linkFindings` on the candidate set in a read-write transaction and then computes
  `CampaignLedger.preview`. The read-only GET stays for read-only roles.
- Test: `BT/service/CampaignLedgerPostgresIntegrationTest.java`

- [ ] **Step 1:** Write the failing test `linkingPreviewMatchesCreateSnapshot`. For an unlinked finding, the POST
  preview's owner distribution equals the snapshot that create records.
- [ ] **Step 2:** Run it; it fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** It passes.
- [ ] **Step 5: Commit:** `feat: link findings before campaign preview`.

### Task C7: Workbench screens

**Files:**
- Modify: `F/features/cve-workbench/WorkbenchMain.tsx`:
  - :208-211: remove `ownershipMode` and `availableGroups`.
  - :340-344: drop `listAssignmentGroups` from the default flow.
  - :372, :682-686: lead from `ApplicationPrincipalPicker`.
  - :1092-1189: finding creation sends `assigneePrincipalId`; tickets use `CveTicketRoutingDialog`.
- Modify: `F/features/cve-workbench/components/FindingsTab.tsx:398-523`. Replace "Assignment / Ownership Logic" with a
  read-only Subject owner (`OwnershipSummaryCard`), the optional assignee and a "Preview ticket routing" action.
- Modify: `F/features/cve-workbench/components/NotifyGroupsPanel.tsx:87-95` and `notifyDrafts.ts:82-85` to use C3.
- Create: `F/features/cve-workbench/components/OwnershipCoverageCard.tsx` (C2) and
  `F/features/cve-workbench/components/LaunchCampaignAction.tsx` (C6 preview, then the existing create with CVE scope
  and finding IDs).
- Modify: `F/features/cve-workbench/vendor-helpers.ts:30-36` (support group is evidence only).
- Remove the workbench's free-text `/assets/assigned-to` lookup and the ServiceNow assignment-group datalist as an
  ownership source (MVP §8.6). External assignment groups appear only inside the ticket routing dialog as mappings or
  overrides.
- Create: `F/features/cve-workbench/components/OrgCveSuppressAction.tsx`. It calls the existing
  `POST /api/cve-detail/{cveId}/suppress` (reason, justification, duration), is shown only to TENANT_ADMIN and
  SECURITY_ANALYST, and is separate from finding-level exceptions.
- Modify: `B/service/CveWorkflowFacade.java:205-244`. The suppress path writes an `EXCEPTION` evidence row through
  `InvestigationEvidenceService.record` (C3).
- Test addition: `orgCveSuppressShownOnlyToAuthorizedRoles` (frontend), and
  `orgCveSuppressWritesExceptionEvidence` in `CveNotificationPostgresIntegrationTest`.
- Test: `F/features/cve-workbench/*.test.tsx` (one test file per new or changed component)

- [ ] **Step 1: Write the failing tests:**
  - `coverageCardShowsTeamUnownedConflictCounts`
  - `leadAnalystUsesPrincipalPicker`
  - `ticketsOpenRoutingDialogWithComponentIds`
  - `notifyExportCallsServerAndShowsExclusions`
  - `launchCampaignSendsFindingIdsAndCveScopeNoOwnerGroup`
  - `correctOwnershipOpensManualAssignmentDialog`
  - `legacyTenantShowsPendingMigration`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.** Move any component that grows past 300 lines into `features/cve-workbench/components/`.
- [ ] **Step 4:** They pass. Run the full frontend gates and attach screenshots of the coverage card, the routing
  dialog and the notification preview.
- [ ] **Step 5: Commit:** `feat: move CVE workbench onto canonical ownership`.

---

## Workstream D: Entra ID and Okta directory sync (spec Part 1)

### Task D1: A directory sync engine shared by every provider

**Files:**
- Create: `B/service/ownership/directory/DirectoryProviderClient.java` (interface)
- Create: `B/service/ownership/directory/DirectoryProviderSync.java` (engine, moved from `ServiceNowDirectorySync.java`
  :158-:504)
- Create: `B/service/ownership/directory/ServiceNowDirectoryProvider.java` (adapts `B/client/ServiceNowDirectoryClient`)
- Modify: `B/service/ownership/ServiceNowDirectorySync.java`. It becomes the scheduled entry point that delegates for
  kind SERVICENOW, keeping the class, the flag and the schedule.
- Test: the existing ServiceNow directory ITs and unit tests, which must pass **unchanged**. Add
  `BT/service/ownership/directory/DirectoryProviderSyncTest.java` with a fake provider.

**Interfaces:**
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
- The engine keeps every existing rule:
  - the run row and advisory lock;
  - the stale-run margin of 30 minutes;
  - a per-page commit before the cursor advances;
  - anomaly holds per table;
  - complete-scan-only deactivation, applied only to people whose `created_source_id` is this source;
  - manager resolution at the end of the users table.
- `resetRequired = true` makes the engine discard the run's partial delta state and start a complete scan in the same
  run, with deactivation deferred until that scan completes without a page error.

- [ ] **Step 1:** Write the failing `DirectoryProviderSyncTest` cases with a fake provider:
  - `cursorAdvancesOnlyAfterPageCommit`
  - `partialScanDeactivatesNothing`
  - `resetRequiredRunsCompleteScanBeforeDeactivation`
  - `anomalyHoldsOnlyThatTable`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement** by moving the code without changing behavior.
- [ ] **Step 4:** The new tests and every existing ServiceNow directory test pass, and
  `mvn -Ppostgres-it verify -Dit.test='*Directory*PostgresIntegrationTest'` is green.
- [ ] **Step 5: Commit:** `refactor: extract provider-neutral directory sync engine`. This commit is a refactor only,
  with no behavior change.

### Task D2: Identity sources per provider kind

**Files:**
- Modify: `B/service/ownership/IdentitySourceService.java:55,381`. Replace `KIND` with a kind parameter and dispatch
  to a `DirectoryProviderClient` from a registry keyed by kind.
- Modify: `B/controller/IdentitySourceController.java`. `POST /api/ownership/identity-sources` takes `kind`; the request
  is a sealed type per kind.
- Modify: `B/service/ownership/GroupTeamMappingService.java:100,258` and `B/service/ownership/GroupMappingResolver.java:58`.
  Mapping is allowed for SERVICENOW, ENTRA and OKTA groups. CMDB resolution step (1) stays `kind = 'SERVICENOW'`.
- Modify: `F/features/ownership/` Sources panel. Add a kind selector and a configuration form per kind.
- Test: `BT/service/ownership/IdentitySourceServiceTest.java`, `BT/controller/IdentitySourceControllerTest.java` and the
  Sources panel test.

**Interfaces:**
```java
public sealed interface SourceRequest permits ServiceNowSourceRequest, EntraSourceRequest, OktaSourceRequest { String displayName(); }
public record EntraSourceRequest(String displayName, String directoryTenantId, String clientId, String clientSecret,
        List<String> groupIds /* scope; empty = all */, String schedule) implements SourceRequest { }
public record OktaSourceRequest(String displayName, String orgUrl, String clientId, String privateKeyPem /* or */, String apiToken,
        List<String> groupIds, String schedule) implements SourceRequest { }
```
- Secrets are write-only and go through `TenantDataCipher`. Configure, test, preview, enable and sync need
  `CONFIGURE_IDENTITY_SOURCE`.
- Each kind is blocked by its own flag and its kill switch: `platform.ownership_kill_switches.source_kind` is `ENTRA`
  or `OKTA`.

- [ ] **Step 1: Write the failing tests:**
  - `entraSourceStoresEncryptedWriteOnlyCredentials`
  - `oktaSourceRejectsNonHttpsOrgUrl`
  - `kindFlagOffReturns409`
  - `killSwitchBlocksOnlyThatKind`
  - `entraGroupCanMapToTeam`
  - `cmdbResolutionIgnoresEntraMappings`
  - The frontend test `sourcesPanelConfiguresEntra`.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: configure Entra and Okta identity sources`.

### Task D3: Entra directory client

**Files:**
- Create: `B/client/EntraDirectoryClient.java`. Reuse the token flow pattern of
  `B/service/patch/intune/IntuneGraphClient.java:64-80`, without sharing its provider key.
- Create: `B/service/ownership/directory/EntraDirectoryProvider.java`
- Modify: `B/client/http/OutboundHostPolicy.java:37,78`. Add `entra-directory=graph.microsoft.com,login.microsoftonline.com`.
- Test: new `BT/client/EntraDirectoryClientTest.java` (`MockRestServiceServer`) and
  `BT/service/ownership/EntraDirectorySyncPostgresIntegrationTest.java`

**Interfaces:**
- **Tables:**
  - `users`: `GET /v1.0/users/delta?$select=id,userPrincipalName,mail,displayName,givenName,surname,accountEnabled,employeeId,department`
  - `groups`: `GET /v1.0/groups/delta?$select=id,displayName,members`, giving memberships through `members@delta`
  - when `groupIds` are scoped: `$filter=id in (...)`, at most 50 per request
- **Cursor:** the `@odata.deltaLink` URL. **Every `nextLink` and `deltaLink` must be on `graph.microsoft.com`** or the
  run fails.
- **Mapping:**
  - `@removed` on a user gives `status = INACTIVE` only in a complete scan.
  - `accountEnabled = false` gives INACTIVE.
  - A member entry with `@removed` is a membership removal, applied only from a complete result. In a delta it is
    recorded as `rows_rejected` and confirmed by the next complete scan.
- **Errors:**
  - 410, or `syncStateNotFound`/`resyncRequired`, gives `Page.resetRequired = true`.
  - 429 or 503 honors `Retry-After` through `OutboundHttpClient`, with bounded retries.
  - 403 reports the missing permission (`User.Read.All` or `GroupMember.Read.All`).

- [ ] **Step 1: Write the failing tests:**
  - `pagesUntilDeltaLink`
  - `rejectsNextLinkOnForeignHost`
  - `retryAfterHonored`
  - `forbiddenNamesMissingPermission`
  - `removedUserIsDeltaOnlyNoDeactivation`
  - The IT `deltaResetMidRunDeactivatesNothingUntilResyncCompletes` (Review Focus 3). Page 1 succeeds, page 2 returns
    410. Expect no INACTIVE rows during the run; after the complete resync, only absent users of this source are
    INACTIVE.
  - The IT `sameEmailFromServiceNowAndEntraLinksOnePerson`
  - `redirectNotFollowed`: a 302 from Graph fails the page (§10.3)
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: sync Entra ID users, groups and memberships`.

### Task D4: Okta directory client

**Files:**
- Create: `B/client/OktaDirectoryClient.java`, `B/service/ownership/directory/OktaDirectoryProvider.java`
- Modify: `B/client/http/OutboundHostPolicy.java`. Add provider `okta`, with the host validated per source:
  `*.okta.com`, `*.oktapreview.com`, `*.okta-emea.com`, or a custom domain listed in
  `HTTP_OUTBOUND_ADDITIONAL_ALLOWED_HOSTS`.
- Test: new `BT/client/OktaDirectoryClientTest.java` and `BT/service/ownership/OktaDirectorySyncPostgresIntegrationTest.java`

**Interfaces:**
- **Auth:** an OAuth service app with private-key JWT (scopes `okta.users.read`, `okta.groups.read`), or an SSWS
  token.
- **Tables:**
  - `users`: `GET /api/v1/users?limit=200&search=lastUpdated gt "<ts>"`. A complete scan omits `search`.
  - `groups`: `GET /api/v1/groups?limit=200`. It records `lastMembershipUpdated`.
  - `memberships`: `GET /api/v1/groups/{id}/users?limit=200`, only for groups whose `lastMembershipUpdated` is after
    the cursor. A complete scan reads every group.
- **Pagination:** follow the `Link: rel="next"` header only when its host equals the source's validated `orgUrl` host.
- **Rate limits:** read `X-Rate-Limit-Remaining` and `X-Rate-Limit-Reset`; back off when remaining is under 10%.
  429 honors the reset time.
- **Status:** `DEPROVISIONED` or `SUSPENDED` gives INACTIVE.

- [ ] **Step 1: Write the failing tests:**
  - `followsLinkHeaderOnSameHostOnly`
  - `rateLimitResetHonored`
  - `incrementalRefetchesOnlyChangedGroupMembers`
  - `suspendedUserInactive`
  - The IT `membershipRemovalOnlyFromCompleteScan`
  - The IT `oneEmailAcrossEntraAndOktaIsOnePersonWithTwoIdentities` (§17.3 journey 4)
  - `redirectNotFollowed`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: sync Okta users, groups and memberships`.

### Task D5: Schedule, health and qualification evidence for directory sources

**Files:**
- Modify: `B/service/ownership/ServiceNowDirectorySync.java`, or create a sibling scheduled bean
  `B/service/ownership/directory/DirectorySyncScheduler.java` that runs every enabled source of every kind on the
  five-minute UTC schedule, skipped on `api` and `schema-migrator` nodes.
- Modify: `Working Knowledge/Ownership/ownership-release-2-qualification.md`. Add a Release 3 directory section with
  the scorecard rows and the live qualification steps against real authorized Entra and Okta tenants.
- Test: new `BT/service/ownership/directory/DirectorySyncSchedulerPostgresIntegrationTest.java`

**D5 additions required by MVP §12–§14 and §19:**
- **Metrics:** per tenant and source, through the existing `MeterRegistry` pattern (see
  `B/aisecurity/azure/AiSecurityAzureMetrics.java`):
  - last attempt, success and duration;
  - cursor age;
  - records fetched, created, updated, deactivated and rejected;
  - membership changes;
  - throttle count and retry-after seconds.
  - Tags carry the tenant ID and source kind only, never names or emails.
- **Alerts** are documented in the qualification section: repeated failure, cursor age above the freshness SLO, and a
  mass-deactivation anomaly.
- **Runbooks** are added to the qualification document: Entra delta token invalid; Okta or Entra throttling or a
  pagination failure; credentials invalid or expired; mass-deactivation anomaly pause.
- **SLO evidence** (§13):
  - incremental freshness: 95% within the schedule plus 15 minutes;
  - user and group search: p95 under 500 ms at 100,000 and 300,000 users, run with the existing Release 1 search
    benchmark harness;
  - a 300,000-user baseline load completes without blocking reads.

- [ ] **Step 1: Write the failing tests:**
  - `schedulerRunsEachEnabledKindOnce`
  - `flagOffSkipsKind`
  - `threeFailuresSetErrorState`
  - `schedulerWithoutTenantContextFailsClosed` (§11 test 4)
  - `metricsCarryNoPii`: assert the tag keys and values are in an allow-list
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.** Write the qualification, alert and runbook sections.
- [ ] **Step 4:** The tests pass.
- [ ] **Step 5: Commit:** `feat: schedule directory sync for every provider`.

---

## Workstream E: AI Grid on the common model (spec Part 2)

### Task E1: AI subjects and parent edges

**Files:**
- Create: `TM/V<M-AI>__ai_ownership_subjects.sql`
- Create: `B/service/ownership/AiSubjectAdapter.java`
- Modify: `B/service/ownership/OwnershipMaintenanceJob.java:81-104`. Add an AI registration step when
  `stateFor(AI_GRID) != LEGACY`.
- Modify the four schema-head files.
- Test: new `BT/service/ownership/AiSubjectAdapterPostgresIntegrationTest.java`

**Interfaces:**
- **SQL:** `ai_security_artifacts` and `ai_grid_systems` each get `ownership_subject_id uuid NULL`, with a
  tenant-inclusive FK to `ownership_subject(tenant_id, id)` and a partial index `WHERE ownership_subject_id IS NULL`.
- **Java:**
  ```java
  public int registerArtifacts(int limit);   // AI_ARTIFACT, source_object_id = artifact id, context_key = ''
  public int registerSystems(int limit);     // AI_SYSTEM, source_object_id = stable_key, context_key = ''
  public int syncEdges(int limit);           // OWNERSHIP_PARENT: artifact -> system (current revision membership);
                                             // child -> parent for CONTAINS, CONTAINS_PROJECT, CONTAINS_RESOURCE, VERSION_OF
  ```
- Edges go through `OwnershipSubjectService`, which rejects cycles. A rejected edge, or one that would exceed depth 6,
  raises one deduplicated review item (type `CONFLICT`, detail `AI_EDGE_REJECTED`) and is skipped.
- An edge whose membership was removed in a later revision is retired.

- [ ] **Step 1: Write the failing tests:**
  - `registersArtifactAndSystemSubjects`
  - `legacyDomainRegistersNothing`
  - `membershipEdgeFollowsCurrentRevision`
  - `cyclicContainsEdgeIsSkippedAndReported` (Review Focus 5)
  - `depthOverSixIsSkippedAndReported`
  - `idempotentOnRerun`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: register AI systems and artifacts as ownership subjects`.

### Task E2: AI finding adapter

**Files:**
- Modify: `B/service/ownership/FindingSubjectAdapterRegistry.java`:
  - :24 Javadoc;
  - :76-95 `select`: add an `AI_POSTURE` and `AI_EXPOSURE` case at version `ai-v1`;
  - :120-141 `linkFindings`;
  - :154-163 `linkBatch`.
- Modify: `B/service/ownership/OwnershipMaintenanceJob.java`. Add an AI link batch.
- Test: `BT/service/ownership/FindingSubjectAdapterPostgresIntegrationTest.java`

**Interfaces:**
- **Targets:**
  - AI_POSTURE uses the `finding_subjects` row with role PRIMARY: `subject_type = 'ARTIFACT'` gives the artifact's
    `ownership_subject_id`, and `'SYSTEM'` gives the system's.
  - AI_EXPOSURE uses the row with role `AFFECTED`, `subject_type = 'AI_SYSTEM'`.
- Linking happens only when `stateFor(AI_GRID) != LEGACY`. VULNERABILITY findings tied to AI-BOM resources stay with
  the CORE targets (D5).

- [ ] **Step 1: Write the failing tests:**
  - `aiPostureLinksToArtifactSubject`
  - `aiPostureSystemPolicyLinksToSystemSubject`
  - `aiExposureLinksToAffectedSystem`
  - `differentlyOwnedPrimaryTargetsYieldConflict` (§6.11 rule 4, §17.3 journey 14). An AI_POSTURE finding with two
    PRIMARY subjects owned by different teams reads CONFLICT. Today posture findings have one PRIMARY row; if that
    holds for all data, this test pins that a second PRIMARY row is not ignored.
  - `pathNodesAreExplanationOnly`: ENTRY_POINT and ROOT_CAUSE artifacts never become the subject.
  - `aiLinkingNoOpWhileLegacy`
  - `aiBomVulnerabilityStaysCore`
  - `linkFindingsIncludesAiKinds`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** The tests pass, and every existing adapter test still passes.
- [ ] **Step 5: Commit:** `feat: link AI findings to AI subjects`.

### Task E3: AI Grid ownership producer

**Files:**
- Create: `B/service/ownership/AiGridOwnershipProducer.java`
- Modify: `B/service/ownership/OwnershipResolutionService.java:63-67`. AI_GRID claims are paused until AI_GRID is
  CANONICAL, the same pattern as AWS and GCP.
- Modify: `B/aisecurity/service/AiGridAssessmentWorker.java:197`. After `resolveRun`, call `producer.publish(runId)`
  when `app.ownership.ai-grid.producer-enabled` is on.
- Test: new `BT/service/ownership/AiGridOwnershipProducerPostgresIntegrationTest.java`

**Interfaces:**
```java
public PublishResult publish(UUID runId); // record PublishResult(int claims, int unmapped, int ended)
```
- **Inputs:** only the provider tag keys that `AiGridOwnershipService` reads today: owner, ownedby, owneremail, team,
  applicationowner, businessowner.
- **Mapping:**
  - The value maps by exact normalized team name or alias through `TeamNamespaceService`.
  - A value that doesn't map raises an `UNMAPPED_VALUE` review item; the value is stored encrypted.
  - An `owneremail` value is never turned into a team.
  - Claims use `source_kind = 'AI_GRID'` and priority AI_GRID.
- **Not inputs:** `ownership_rules` matches and CONFIRMED rows.
- **Anomaly:** `OwnershipSourcePolicy.anomalous` applies to each run.
- **Ending claims:** a tag that disappears ends the claim only when the artifact was fully observed in the run.
- **Freshness (MVP §12.1):** set `stale_after = observed_at + max(2 × source interval, 24h)` and
  `expires_at = observed_at + min(max(3 × interval, 72h), 30d)`. The interval is the AI Grid discovery connector's
  schedule.
- **Metrics (MVP §14):** claims created, superseded, expired and rejected, and unmapped values, tagged with the tenant
  ID only.

- [ ] **Step 1: Write the failing tests:**
  - `tagMapsToTeamClaim`
  - `unmappedTagRaisesReviewItem`
  - `ownershipRulesNotRepublished`
  - `claimsPausedUntilCanonical`
  - `anomalousRunHolds`
  - `partialObservationEndsNothing`
  - `claimCarriesStaleAndExpiryFromSchedule`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: publish AI Grid owner tags as ownership claims`.

### Task E4: AI_GRID qualification and switch

**Files:**
- Modify: `B/service/ownership/OwnershipCutoverService.java`:
  - :63-85 `qualify`: add `addAiGridChecks`;
  - :149-164 `addLinkBacklog`: AI kinds;
  - :199-204 `transition`: re-enqueue AI claims;
  - :209-228 `compare`: an AI variant;
  - :230-234 `requireSwitchable`: allow AI_GRID.
- Modify: the frontend cutover panel in `F/features/ownership/`, so it shows the AI_GRID domain.
- Test: `BT/service/ownership/OwnershipCutoverPostgresIntegrationTest.java`

**Interfaces:**
- **Gates:**
  - every active artifact and system is registered;
  - the AI link backlog is 0;
  - the dark comparison of legacy `ai_security_artifacts.owner_name` against the effective team name is within the
    tolerance in phase-0C §2, which is OPEN until the canary;
  - the producer has had no anomaly hold in the last 24 hours.
- **Evidence:** the same entry shape as CLOUD_BOM: `evidence.aiLinkBacklogFindings`, `evidence.aiUnregisteredSubjects`
  and `evidence.aiCompareMismatches`.
- On go, the report hash is bound, as in Release 2.

- [ ] **Step 1: Write the failing tests:**
  - `aiGridQualifyReportsBacklogAndMismatches`
  - `aiGridSwitchRequiresPassingHash`
  - `aiGridNoGoReturnsToLegacyBeforeAcceptance`
  - `coreAndCloudBomQualificationUnchanged`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: qualify and switch the AI_GRID ownership domain`.

### Task E5: Stop AI Grid legacy owner writes after the switch

**Files:**
- Modify: `B/aisecurity/service/AiGridOwnershipService.java`. `resolveRun` (:38-74), `update` (:107-119) and `confirm`
  (:76-96) do nothing when `stateFor(AI_GRID) == CANONICAL`. `upsertGap` (:199-219) derives `UNRESOLVED_OWNER` from the
  effective status.
- Modify: `B/aisecurity/service/AiGridFindingService.java:113-150`, `B/aisecurity/service/AiGridExposureFindingService.java:142-147`.
  No `owner_group` write once CANONICAL.
- Modify: `B/aisecurity/controller/AiGridController.java:297-303`. The CANONICAL body is `{teamId, reason}` and calls
  `ManualAssignmentService` on the artifact subject. The LEGACY body is unchanged.
- Modify: `F/pages/AiAssetDetailPage.tsx:96-105,199-241`. When canonical, show `OwnershipSummaryCard` and
  `ManualAssignmentDialog`.
- Test: new `BT/aisecurity/AiGridOwnerAuthorityPostgresIntegrationTest.java`, `F/pages/AiAssetDetailPage.test.tsx`

- [ ] **Step 1: Write the failing tests:**
  - `legacyConfirmStillWritesOwnerGroup`
  - `canonicalConfirmCreatesManualClaimAndNoOwnerGroup`
  - `canonicalRunWritesNoLegacyOwnerColumns`
  - `canonicalFindingCreationLeavesOwnerGroupNull`
  - The frontend test `canonicalArtifactUsesAssignmentDialog`.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: route AI owner changes through canonical assignment`.

## Workstream F: Final consumer wave (spec Part 6)

### Task F1: AI read wave and AI Grid consumers

**Files:**
- Modify: `B/service/ownership/OwnershipReadAdapter.java:30,55-72`. Add an `@Value("${app.ownership.read-waves.ai:}")`
  setting for `Consumer.AI`.
- Modify `B/aisecurity/service/AiGridApiService.java:549,759` (rows), and the AI inventory and detail DTO mapping, to
  read through the adapter.
- Modify `B/aisecurity/service/AiGridCoverageService.java:71-122`. The coverage projection takes its owner from the
  adapter when the wave is canonical.
- Modify the metrics readers to use the adapter's status instead of `owner_group` and `owner_state`:
  `AiGridRunMetricsService.java:135`, `AiGridR2CertificationService.java:170-177`, `AiExposureIntelligenceService.java:59,101`
  and `AiGridReconciliationService.java:78-97`.
- Modify: `F/features/ai-security/types.ts:435,497,1013,1030`, `F/pages/AiFindingsPage.tsx:195`,
  `F/pages/AiExposuresPage.tsx:90-96`, `F/pages/AiFindingDetailPage.tsx:123` and `F/pages/AiInventoryPage.tsx:308`.
  Each reads the ownership envelope.
- Test: new `BT/aisecurity/AiOwnershipReadWavePostgresIntegrationTest.java` and the frontend tests of each page.

**F1 additions required by MVP §9.5, §9.6 and §15.4:**
- **AI inventory lists** (`AiInventoryAssetsPage`, `AiKnowledgeMcpInventoryPage`): Owner Team, Ownership Status and
  Ownership Source columns, with `ownerTeamId` and status filters. They use the existing `OwnerFilters.tsx`.
- **AI details:** `OwnershipSummaryCard`, with direct or inherited ownership and a link to the containing system.
- **AI-BOM declared resources** (`AiBomDeclaredResourcesPage`, `AiBomDeclaredResourceDetailPage`): show the linked
  artifact's ownership. An unlinked resource shows Unowned with the reason "not linked to an AI artifact" (D5).
  Ownership text is never copied into BOM rows.
- **Wave telemetry:** a counter of mismatches between the legacy owner label and the canonical team, per tenant, for
  the 24-hour wave observation (§15.4).
- Additional tests: `aiInventoryOwnerTeamFilter`, `declaredResourceShowsLinkedArtifactOwner`,
  `unlinkedDeclaredResourceShowsReason` and `mismatchCounterIncrements`.

- [ ] **Step 1: Write the failing tests:**
  - `waveOffReturnsLegacyEnvelope`
  - `waveOnCanonicalReturnsTeamId`
  - `waveOnButDomainLegacyReturnsPendingMigration`
  - `rollbackFlipRestoresPreviousShape`
  - `metricsUseCanonicalStatusWhenWaveOn`
  - The frontend test `ownerColumnRendersEnvelopeStates`.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: read AI Grid ownership through the read adapter`.

### Task F2: Findings list projection and filters go canonical

**Files:**
- Create: `TM/V<M-PROJ>__finding_projection_ownership.sql`. Check the projection table name in
  `FindingProjectionRefreshService` first. If the projection can join `ownership_effective_assignment` within the
  query budget instead, skip the migration and record why in phase-0C.
- Modify: `B/service/FindingProjectionRefreshService.java:102-140`, `B/service/FindingProjectionQueryService.java:136-137,216,230,424,429`
- Modify: `B/.../FindingFilterSpecifications.java:50,56,379-384,467-472`. The `ownerGroup` and `supportGroup` LIKE
  filters apply only while the findings wave is off.
- Modify: `B/service/FindingQueryService.java:400,410`. When canonical, `supportGroup` is labeled evidence in the
  ownership map.
- Modify: `F/pages/FindingsPage.tsx:48-69,165-176,286,588-637,883,903` (the columns and filters follow the wave)
- Test: the existing projection ITs plus `FindingProjectionOwnershipPostgresIntegrationTest`, and `FindingsPage.test.tsx`

- [ ] **Step 1: Write the failing tests:**
  - `projectionCarriesOwnerTeamAndStatus`
  - `ownerGroupFilterIgnoredWhenWaveOn`
  - `teamRenameKeepsFilterResults`
  - `queryPlanUsesIndex`: assert the EXPLAIN on a seeded 100k-row table has no sequential scan on the owner filter.
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: project canonical owner into findings list`.

### Task F3: Saved queues filter by team

All data is disposable test data, so legacy saved queues are not migrated.

**Files:**
- Modify: `B/service/PersonalFindingQueueService.java:270-327` and `B/service/FindingQueueResolutionService.java:65,95,101`
- Test: new `BT/service/FindingQueueOwnershipPostgresIntegrationTest.java`

**Interfaces:**
- While the findings wave is canonical, saving a queue with `ownerGroup` or `supportGroup` is a 400 that names the
  field. Use `ownerTeamId` and `ownershipStatus`, which are already persisted.
- A stored queue that still has a legacy key resolves without that filter and returns a warning
  `LEGACY_OWNER_FILTER_IGNORED`. It never matches by free text.
- Test queues that have legacy keys are deleted and reseeded. There is no data migration.

- [ ] **Step 1: Write the failing tests:**
  - `saveWithOwnerGroupRejectedWhenCanonical`
  - `legacyKeyIgnoredWithWarning`
  - `ownerTeamQueueSurvivesTeamRename`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: saved queues filter by owner team`.

### Task F4: Remaining text readers

**Files:**
- Modify: `B/ticketing/JiraTicketingProvider.java:496-497`. Print "Owner team" from the routed batch and "Assignment
  group" separately.
- Modify: `B/service/CveInvestigationAiSummaryService.java:335`. The owner comes from `CveOwnershipCoverageService`
  (C2), not from the request.
- Modify: `F/components/CVEInvestigationSummary.tsx:214-267,457-461`. Remove the hardcoded owners and use coverage
  buckets.
- Modify: `B/service/FindingsScoreService.java:162`. Document `ASSET.owner` as evidence; there is no behavior change.
- Test: `JiraTicketingProviderTest`, `CveInvestigationAiSummaryServiceTest`, `CVEInvestigationSummary.test.tsx`

- [ ] **Step 1: Write the failing tests:**
  - `jiraBodyShowsOwnerTeamAndGroupSeparately`
  - `summaryIgnoresClientSuppliedOwner`
  - `docxUsesCoverageBuckets`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: use resolved owners in tickets, summaries and exports`.

### Task F5: Ownership dashboards and governed exports

**Files:**
- Modify: `B/controller/OwnershipReadController.java:62-66`. Coverage accepts the CAMPAIGNS, TICKETS and AI consumers
  and can be segmented by `subjectType` and `findingKind`.
- Create: `F/features/ownership/OwnershipCoverageWidget.tsx` and `F/features/ownership/ExceptionsByTeamWidget.tsx`,
  placed on `/exposure`. These are risk metrics, which that page allows.
- Create: `B/service/GovernedExportService.java`. It does the role check, quota, `audit_events` row and watermark
  header line `Exported by <actor> at <ts> for tenant <slug>; reason: <reason>`. A reason is required when PII columns
  are included.
- Apply it to the CVE report export (`B/controller/CveDetailController.java:211-217`) and to C3 and the findings
  CSV, if one exists.
- Test: `GovernedExportServiceTest`, controller ITs and the widget tests.

- [ ] **Step 1: Write the failing tests:**
  - `cveReportExportAudited`
  - `piiExportRequiresReason`
  - `watermarkLinePresent`
  - `coverageSegmentedBySubjectType`
  - `widgetShowsUnownedNotNullChecks`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: add ownership dashboards and governed exports`.

### Task F7: Accessibility, visual regression and the Release 3 scorecard

**Files:**
- Modify: the browser journey fixtures and screenshot baselines for every screen changed in A, B, C, E and F, through
  the existing pinned Playwright workflow.
- Modify: `Working Knowledge/Ownership/ownership-release-2-qualification.md`, or create
  `ownership-release-3-qualification.md`: the scorecard rows (plan §18), the enablement order and a rollback table with
  one row per flag and wave.
- Modify: `Working Knowledge/Ownership/ownership-capability-mvp-plan.md`, Implementation status.

- [ ] **Step 1:** Add the axe checks and journeys:
  - workbench to tickets;
  - finding false positive;
  - AI artifact assignment;
  - configuring an Entra source.
- [ ] **Step 2:** Run the on-demand browser workflow locally in the pinned image. It reports no axe violations, and any
  screenshot diffs are reviewed.
- [ ] **Step 3:** Write the scorecard and the rollback table.
- [ ] **Step 4: Commit:** `docs: add Release 3 qualification scorecard`.

**F7 additions required by MVP §10.5, §11, §13, §17.3, §18 and §19** (all are release gates, not code):
- **STRIDE review** covering: the Entra and Okta sources, identity linking, AI claim admission, CVE multi-team
  aggregation, notification recipient selection, per-batch ticket override, and the
  governed exports. Record the findings and any fixes as tasks.
- **Tenant isolation suite:** §11 tests 1–12 for every table and controller added in Release 3, collected in one IT
  class `Release3TenantIsolationPostgresIntegrationTest`.
- **§17.3 journeys** 4, 14, 15–21 and 22 (AI_GRID switch and AI wave rollback) as browser journeys or Postgres ITs.
  Each journey names its test in the scorecard.
- **§13 SLOs and product-quality targets** on the qualification dataset, at expected and 3x size, including the AI
  systems and artifacts row (250,000 and 750,000) and the CVE coverage row.
- **§18 rows:** Identity (Entra and Okta), Producers (AI Grid), AI inventory, AI findings, Exceptions, Suppression
  rules, CVE investigation, Ticket, Accessibility and Operations. Each row has evidence or a named, time-bound
  exception.
- **§19 runbooks:** AI Grid consumer rollback, AI_GRID canary failure in switch steps 1–4, and the Entra and Okta
  runbooks from D5.

### Task F8: Finding assignee is an application principal

MVP §9.8, §9.10 and §8.6 call for this, and it closes the Release 2 gap that nothing writes
`findings.assignee_principal_id` outside the workbench.

**Files:**
- Modify: `B/dto/FindingWorkflowUpdateRequest.java` (add `UUID assigneePrincipalId`), `B/service/FindingWorkflowService.java`
  and the bulk workflow path.
- Modify: `F/pages/FindingDetailPage.tsx:223,269,401-402`. While the findings wave is canonical for the finding's
  domain, replace the free-text Assigned To with `ApplicationPrincipalPicker` and remove the editable Assignment Group.
  The legacy domain keeps today's fields. Raw CMDB fields move into an expandable evidence section (:1103).
- Modify: `F/pages/FindingsPage.tsx:988` and the bulk actions. Bulk assignee uses principal IDs. A bulk free-text
  owner-group change is removed for canonical rows.
- Test: `FindingWorkflowServiceTest`, a controller IT, and the page tests.

- [ ] **Step 1: Write the failing tests:**
  - `assigneeMustBeActiveMember`
  - `assigneeDoesNotChangeOwnership`
  - `ownerGroupRejectedForCanonicalFinding` (409)
  - `ownerGroupStillAcceptedForLegacyDomain`
  - `detailShowsPrincipalPickerWhenCanonical`
  - `bulkAssigneeSendsPrincipalIds`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass.
- [ ] **Step 5: Commit:** `feat: assign findings to application principals`.

### Task F9: Raw support-group displays become evidence

MVP §9.3 and §9.6 require this: no screen presents raw CMDB fields as the resolved owner.

**Files:** `F/pages/HostAssetDetailPage.tsx:419,724`, `F/pages/InventoryPage.tsx:209,282,318`,
`F/pages/VulnRepoCveAssetsPage.tsx:190,204,515` (support-group filter), `F/pages/SoftwareIdentityDetailPage.tsx:72,271,333,901`
and `F/features/cbom/CbomPortfolioPanel.tsx:15`.

- Each raw `supportGroup`, `ownerTeam` or `ownerEmail` value is shown only inside "Observed ownership evidence", with
  its source.
- Owner columns and filters use the ownership envelope and `OwnerFilters`.
- The CVE assets support-group filter becomes an Owner Team filter while the inventory wave is canonical, and stays as
  it is otherwise.
- Software identity detail groups occurrences by owner team and shows coverage such as "3 teams". It never shows one
  global owner (§6.12).

- [ ] **Step 1: Write the failing tests:**
  - `hostDetailShowsSupportGroupOnlyAsEvidence`
  - `cveAssetsOwnerTeamFilterWhenCanonical`
  - `softwareIdentityShowsTeamCoverageNotSingleOwner`
- [ ] **Step 2:** Run them; they fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4:** They pass. Run the full frontend gates and attach screenshots.
- [ ] **Step 5: Commit:** `feat: show raw ownership fields as evidence only`.

---

## Execution order

```
T0.1 ─┬─ A1 ─ A2 ─┬─ A3
      │           └─ A4
      ├─ B1 ─ B2 ─ B3 ─┬─ B5
      │                ├─ B6
      │                ├─ B7
      │                └─ B8 (needs only B1)
      ├─ D1 ─ D2 ─┬─ D3 ─┐
      │           └─ D4 ─┴─ D5          (independent track; enabling it on any deployed tenant is blocked on KMS)
      ├─ C1 ─ C2 ─ C3 ─ C4 ─ C5 ─ C6 ─ C7   (C7 needs A2, B7, C2–C6)
      └─ E1 ─ E2 ─ E3 ─ E4 ─ E5             (E4 switch rehearsal needs B6)
                                   F1 (needs E4) ─ F2 ─ F3 ─ F4 (needs C2) ─ F5 ─ F8 (needs C5) ─ F9 ─ F7 (last)
```

- **Migration merge order:** `M-EXC` (B1), then `M-INV` (C1), then `M-AI` (E1), then `M-PROJ` (F2, if it is needed).
  Each one bumps the four head files, so they are numbered and merged one at a time, never in parallel branches.
- **Pilot impact (D1):** with every domain LEGACY, the behavior visible in a deployed tenant changes only in workstreams A
  (dialogs on the legacy path), B (typed exceptions and the fixes) and C1/C3/C5 (lead principal and server
  notifications). Everything else is dark until a domain is switched and a wave is enabled.
- **No customer data jobs:** all tenant data is disposable test data. Nothing is backfilled, exported or migrated.
  Migrations stay append-only (CLAUDE.md). A migration that would fail on old test rows, such as the B5 status check, is
  handled by deleting and reseeding the test data, never by editing an applied migration.

## Traceability to the MVP plan

Every Release 3 requirement in `ownership-capability-mvp-plan.md`, and the task that delivers it. "Out of scope" means
the MVP plan places it in another release or in §21.

| MVP section | Requirement | Task |
|---|---|---|
| §2 items 3, 5, 11, 12, 14, 15 | Entra and Okta sync; AI Grid claims; AI common model; exceptions independent of ownership; CVE multi-team; stable-ID tickets | D1–D5; E3; E1–E5, F1; B1–B7; C2, C7; A1–A4 |
| §4.1 | Entra delta; Okta paging and incremental; AI inventory and AI-BOM; AI findings; exception management; suppression rules | D3; D4; E1, F1; E2; B1–B7; B8 |
| §5 | Role matrix; analyst workflow scope (b) | Global constraints; C1 |
| §6.1 step 2 | Block source enablement until key readiness | D2 (existing readiness check, tested) |
| §6.5, §6.6 | Entra and Okta workflow steps 1–9 and 1–8 | D2–D5 |
| §6.8, §6.9 | AI Grid producer at priority 4; Entra and Okta at priority 6 | E3; **deviation D3** |
| §6.10 | Manual assignment with preview and reason | C5 (UI), E5 (AI) |
| §6.11 | AI_POSTURE and AI_EXPOSURE adapters; conflict on differently owned primaries | E2 |
| §6.12 (AI inventory and AI-BOM) | Common subjects; inheritance; AI-BOM through the artifact | E1, F1 (D5) |
| §6.14 | Exception lifecycle; owner snapshots; no ownership predicates in suppression rules | B1–B8 |
| §6.15 | CVE workflow steps 1–10 | C1–C7, A2 |
| §7.3 | Snapshot references at request and decision | Existing on requests; B3 on events |
| §7.4 | `lead_principal_id`, `coordinating_team_id`, action evidence | C1, C3 |
| §7.5 | `exception_type` on the finding projection | B1 (`exception_expires_at` = `suppressed_until`; `exception_state` derived from status) |
| §8.4 | Idempotency on mutations | Global constraints |
| §8.5 | Exception API compatibility; ownership predicates rejected; org-wide CVE suppression kept separate | B3, B8, C7 |
| §8.6 | AI owner confirm becomes manual assignment; `leadPrincipalId`; workbench group list removed; free-text `/assets/assigned-to` removed | E5; C1; C7 |
| §8.7 | CVE coverage; investigation mutations; manual finding assignee; notify and ticket previews | C2; C1; C4; C3, A1–A2 |
| §9.5 | AI inventory detail and lists | E5, F1 |
| §9.6 | AI-BOM and software identity screens | F1, F9 |
| §9.7, §9.8, §9.10 | Saved queues by team (test queues reseeded); principal assignee; no free-text group | F3; F8 |
| §9.9 | Exception UI, panel and filters | B7 |
| §9.11 | Campaign exceptions campaign-local; FP and accepted-risk outcomes | B1, B5 |
| §9.12 | Workbench | C5, C7 |
| §9.13 | Ticket dialogs | A2–A4 |
| §9.14 | Dashboards, search and exports | F5, F4 |
| §9.15 | Shared components | C5, B7 (the rest already exist under `features/ownership/`) |
| §10.1–§10.5 | Keys, masking, connectors, exports, STRIDE | Global constraints; D3, D4; F5; F7 |
| §11 | Tenant tests 1–12 | Per-task tests; F7 |
| §12.1 | AI claim freshness | E3 |
| §12.3 | Anomaly pause | D1, E3 |
| §12.4 | Investigation coverage reconciliation | C2 (only if the cache is needed) |
| §13 | SLOs and quality targets | C2, D5, F2, F7 |
| §14 | Metrics and alerts | D5, E3, F1 |
| §15.3 | AI_GRID domain switch | E4 |
| §15.4 | AI consumer wave with 24-hour telemetry and rollback | F1 |
| §16.3 | Release 3 Phase 0B contracts | T0.1 |
| §17.3 journeys 4, 14–22 | End-to-end journeys | F7 |
| §18 | Scorecard | F7 |
| §19 | Runbooks | D5, F7 |
| §21.7, §21.8, §21.15 | Extended IdPs; Azure resources; owner-aware suppression | Out of scope (deferred) |
| §15.5, §16.7 | Legacy removal | Out of scope (cleanup). With no live customer, cleanup needs no customer data plan |
