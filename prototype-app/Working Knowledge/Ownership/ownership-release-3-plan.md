# Ownership Release 3 plan (§16.6)

Status: draft for review. Plan only: no code, no migrations, no tests run.
Base: branch `feat/ownership-release-3` at `872c7113` (cut from `fix/ownership-post-merge-hardening`; packaged heads
platform V31, tenant V81).
Plan: [ownership-capability-mvp-plan.md](ownership-capability-mvp-plan.md) §16.6. Extends
[ownership-phase-0b-contracts.md](../../docs/ownership/ownership-phase-0b-contracts.md).

"Next tenant migration" means V82 only if the hardening branch adds no migration first. Numbers are to be confirmed
before use.

**No live customer.** The application is still in development and all tenant data, including the "first customer"
tenant the MVP plan mentions, is disposable test data. Release 3 therefore migrates, backfills and exports no legacy
data. Test data that no longer fits is deleted and reseeded. Migrations stay append-only.

## What the code shows today

These findings shape the plan. Three of them are defects that exist today.

- **Directory schema is already in place.** V21, V22 and platform V16 already allow `ENTRA` and `OKTA` as
  identity-source kinds, claim sources and kill switches. They also allow the subject types `AI_SYSTEM` and
  `AI_ARTIFACT`. `DirectoryService` already works for any provider. What is ServiceNow-only: `ServiceNowDirectorySync`,
  `IdentitySourceService` (`KIND = "SERVICENOW"`) and the group-to-team mapping code (`GroupTeamMappingService:100,258`,
  `GroupMappingResolver:58`). `IntuneGraphClient` already does the Entra app-only token flow.
- **AI Grid ownership is a separate system.**
  - `AiGridOwnershipService` reads `ownership_rules` and provider tags.
  - It writes six owner columns on `ai_security_artifacts`, the owner history table (`ai_grid_owner_history`) and the
    coverage-gap table (`ai_grid_coverage_gaps`).
  - `PUT /ai-artifacts/{id}/owner` writes CONFIRMED and then bulk-updates `findings.owner_group`. The AI posture and
    exposure finding services (`AiGridFindingService`, `AiGridExposureFindingService`) also write `owner_group`.
  - `FindingSubjectAdapterRegistry` has no adapter for AI findings. `OwnershipCutoverService.requireSwitchable` refuses
    AI_GRID.
  - The `AI` reader in `OwnershipReadAdapter` has no wave setting, so it is always off.
- **Ticket callers.** Only `FindingTicketDialog` previews and sends a routing hash. Five callers send neither:
  - Findings bulk action
  - Finding detail's "+ Create Incident" modal
  - Vuln Repo CVE assets
  - Configurations auto-finding rules
  - the workbench

  The frontend CVE ticket request type (`features/cve-workbench/types.ts`) has no `routingHash` field. An override
  applies to the whole request and collapses everything into one batch.
- **Workbench.**
  - `investigations.assigned_to` and `investigation_runbook.lead_analyst` are free text.
  - Notification export is a `.txt` file built in the browser (`NotifyGroupsPanel.tsx`).
  - There is no campaign launch.
  - Tickets send a support group per asset with no preview.
  - `ApplicationPrincipalPicker`, `ManualAssignmentDialog` and `OwnershipSummaryCard` exist only in the plan doc.
    Nothing in the frontend calls the subject manual-assignment endpoint (`OwnershipSubjectController`).
- **Exceptions.**
  - Finding status is limited to OPEN, RESOLVED, SUPPRESSED and AUTO_CLOSED.
  - A false positive is stored as SUPPRESSED with the reason text prefixed `FALSE_POSITIVE:`, and the screen label is
    read back from that text.
  - `MANUAL_FALSE_POSITIVE` and `AUTO_SUPPRESSED_BY_RULE` are read but never written.
  - Suppression requests refuse anything that is not CRYPTO (`FindingSuppressionRequestService:67`).
  - Campaign exceptions have no status check and no expiry, and EXPIRED is never set.
  - **Defect:** "Mark false positive" on the AI exposures page (`AiExposuresPage.tsx:67`) always fails with a 400. The
    backend (`AiGridApiService:664`) only accepts ACCEPTED, REJECTED, RISK_ACCEPTED and NEEDS_EVIDENCE.
  - **Defect:** "Under Investigation" sends a `decisionState` field that `FindingWorkflowUpdateRequest` does not have.
    The only effect is reopening the finding.
- **Remaining legacy readers.**
  - The findings list projection (`FindingProjectionRefreshService`) copies `owner_group` and `support_group` and
    filters them with ILIKE.
  - The JPA filters (`FindingFilterSpecifications`), the saved queues (`platform.personal_finding_queues.filter_json`
    keys `ownerGroup` and `supportGroup`), Jira ticket bodies and the `ASSET.owner` scoring predicate still read the
    legacy values.
  - The CVE AI summary (`CveInvestigationAiSummaryService`) takes its owner from data the browser sends.
  - The AI Grid metrics and certification code (`AiGridRunMetricsService`, `AiGridR2CertificationService`) reads
    `owner_group`.
  - The investigation DOCX (`CVEInvestigationSummary.tsx`) has hardcoded owners.
  - The dashboards have no owner widgets at all.
  - No export has a watermark, and the CVE report export is not audited.

## Part 1. Entra ID and Okta directory sync

**Scope**
- Turn `ServiceNowDirectorySync` into a shared run engine: run row, advisory lock, cursor commit per page, anomaly
  hold, complete-scan deactivation, cancellation.
- Each provider supplies a client:
  - **Entra:** Microsoft Graph with app-only tokens. Use `/users/delta` and `/groups/delta` (with membership changes),
    keeping the delta link as the cursor. If Graph rejects the delta link (410 or resync), run a full resync that
    deactivates nothing until it completes. Honor `Retry-After` on 429.
  - **Okta:** an OAuth service app (private-key JWT preferred over an API token). Follow `Link` pagination only on the
    validated host. For incremental runs, use `lastUpdated` for users and groups and the group's
    `lastMembershipUpdated` to refetch members. Run scheduled complete scans.
- Make `IdentitySourceService` work per provider: configure, test, preview, enable and pause for each kind.
- Extend group-to-team mapping and `team_member` to ENTRA and OKTA groups. CMDB resolution stays ServiceNow-only.
- Add new outbound host providers (`entra-directory`, `okta`) separate from `intune`. Okta hosts are validated per
  source.
- Add one flag per provider (`app.ownership.{entra,okta}.directory-enabled`) plus the existing kill switches.

**Schema impact:** none expected. Credentials go through `TenantDataCipher`, and scope, mapping and cursor already live
in the existing JSON columns. If a gap appears, it goes in the next tenant migration.

**Decision needed:** whether directory groups produce ownership claims (V22 has a DIRECTORY priority class). The
recommendation is **no claims in Release 3**: directory people and groups have no subject to own.

**This departs from the MVP plan.** §6.8 lists "Entra/Okta: explicitly configured ownership attribute/group only,
optional enrichment below CMDB/cloud structured fields", and §6.9 gives it priority 6. Neither section says which
subject such a claim would target, and §2 does not require it. The phase-0C contract must either record the deviation
as approved, or define the target subject and add the claim work to Release 3 (task D6 in the implementation plan).

**Writers and readers**
- Writers: `DirectoryService` stays the only writer of people and groups. `identity_import_run` keeps its
  `PROVIDER_SYNC` kind. `GroupTeamMappingService` writes mappings.
- Readers: the hub's Sources and Mappings screens, directory search, and team membership. Team membership in turn
  feeds campaign TEAM recipients and notifications.

**Tests**
- Contract tests with `MockRestServiceServer`:
  - Entra: delta paging and Graph's "removed" markers.
  - Okta: `Link` pagination with a foreign host refused.
  - Throttling with `Retry-After`, and denied permissions.
- Postgres ITs:
  - The same email arriving from ServiceNow and Entra links to one person, and the person is created only by the first
    source.
  - A partial scan changes no status.
  - A delta resync never deactivates people mid-run.
  - Anomaly holds, and mapping-driven team membership.

**Rollback:** pause the source or flip the kill switch. Synced rows stay. A provider never deactivates people created
by another source, so nothing else is affected.

**Pilot scope:** does not depend on it, because this is directory data, not domain authority. But the PII encryption
needs a real tenant-key wrapper, so **enabling it on any deployed tenant is blocked on the KMS wrapper** in either
pilot option.
Qualification also needs real authorized Entra and Okta tenants.

**Legacy data:** none.

## Part 2. AI Grid on the common model

**Scope**

*Subjects*
- One `AI_ARTIFACT` subject per `ai_security_artifacts` row, keyed by the artifact UUID, as assets are.
- One `AI_SYSTEM` subject per `ai_grid_systems` row, keyed by `stable_key`.
- Parent edges come from the current system revision's members and from CONTAINS and VERSION_OF relationships, bounded
  at depth 6.
- **Decision needed:** inheritance from a cloud account or asset (CLOUD_BOM) into an AI subject. The recommendation is
  to defer it, because AI families stay in the AI_GRID domain.

*Producer*
- A new `AiGridOwnershipProducer` publishes provider owner tags as `AI_GRID` claims. Tags map only by exact team name or
  alias. Values that don't map raise UNMAPPED review items.
- Rule matches from `ownership_rules` are **not** republished. This follows §6.12: AI Grid owner rows are not
  converted.
- Claims stay paused until AI_GRID is CANONICAL, the same pattern `OwnershipResolutionService` uses for AWS and GCP.

*Finding adapter*
- Add an AI_POSTURE and AI_EXPOSURE case to `FindingSubjectAdapterRegistry`:
  - **AI posture findings** link to their PRIMARY `finding_subjects` row (an artifact or a system).
  - **AI exposure findings** link to the AFFECTED `AI_SYSTEM`.
- Add the kinds to `linkFindings` and add a batch step in `OwnershipMaintenanceJob`.

*`PUT /ai-artifacts/{id}/owner`*
- The endpoint dispatches on authority.
- **While LEGACY:** behavior is unchanged, including the `owner_group` write.
- **Once CANONICAL:** it becomes a manual subject assignment through `ManualAssignmentService`, taking a team ID and a
  reason, with a preview. It stops writing `owner_group` and the AI owner columns.

*Domain switch*
- `OwnershipCutoverService` gets AI_GRID qualification:
  - a dark comparison of legacy `owner_name` against the effective owner;
  - the link backlog for AI findings;
  - permission to switch.
- On go, the legacy writers stop:
  - `AiGridOwnershipService.update`/`confirm`
  - the owner stamps in `AiGridFindingService` and `AiGridExposureFindingService`
  - the coverage-gap `UNRESOLVED_OWNER` upsert, which instead derives from the effective status.

*AI-BOM*
- AI-BOM vulnerability findings have kind VULNERABILITY, so today they fall under CORE.
- **Decision needed:** a declared model that is linked to an artifact can stay with the asset or occurrence subject
  (CORE), or move to the artifact subject (AI_GRID). The recommendation is to keep CORE in Release 3 so these findings
  don't change domain.

**Schema impact:** next tenant migration. Add a nullable, tenant-inclusive `ownership_subject_id` to
`ai_security_artifacts` and `ai_grid_systems`, with partial indexes for "not linked yet". Nothing is dropped; the legacy
owner columns are frozen and removed in cleanup.

**Writers and readers**
- Writers: the producer, the adapter, the maintenance job, `ManualAssignmentService`, and the switch itself.
- Readers: listed in Part 6, where AI is the consumer wave.

**Tests**
- Postgres ITs:
  - subject and edge registration from real system revisions;
  - the adapter's targets, including that it does nothing while LEGACY;
  - the owner endpoint on each authority path;
  - the legacy writers do nothing once CANONICAL;
  - the dark comparison.
- Rehearse the switch on a canary tenant.

**Rollback**
- Before the go decision: return to LEGACY.
- After it: turn off the AI read wave (the compatibility adapter) and keep the claims.

**Pilot scope:** matters for the pilot **only if Static AI Grid is in scope**. If every domain stays LEGACY, build all
of this dark and nothing is visible.

**Legacy data:** none to migrate. CONFIRMED owners and owner history are dropped as §6.12 says; they are test data.

## Part 3. CVE investigation workbench

**Scope**

*Ownership coverage endpoint*
- New: `GET /api/cve-detail/{cveId}/ownership-coverage`.
- It runs through `OwnershipReadAdapter` and groups by team ID.
- It also returns separate buckets for Unowned, Conflict and Pending migration.
- Counts cover assets, occurrences, open findings and exception states.
- CMDB `supportGroup` becomes an evidence label only.

*Lead and coordinating team*
- Lead analyst becomes a principal ID, chosen with a new `ApplicationPrincipalPicker`.
- The optional coordinating team is shown separately from the affected owners.

*Finding creation*
- The manual-finding path derives the owner from the finding's subject.
- The `OwnershipRuleService` stamp is gated off once CORE has left LEGACY.
- An optional assignee principal writes `findings.assignee_principal_id`, which also closes the Release 2 gap that
  nothing writes it.

*Ownership corrections* open a new subject-level `ManualAssignmentDialog`. It generalizes `AssignOccurrenceOwnerDialog`
and calls `OwnershipSubjectController`.

*Analyst scope (MVP §5).* An analyst who leads a CVE investigation may assign owners for that investigation's affected
subjects. `ManualAssignmentService` today allows only subjects of findings assigned to the analyst, so this scope must be
added. The server derives the subject set from the investigation's `lead_principal_id`. The 30-day expiry, the
100-descendant and 1,000-finding limits and the analyst alert are unchanged.

*Notifications*
- The server provides a preview and an export: canonical teams and their channels, plus what is excluded and why.
- Exports are audited and recorded as evidence.
- This replaces the browser `.txt` export.

*Campaign launch* passes the CVE scope and the finding IDs to `CampaignService` and shows `CampaignService.preview`.
**Known gap:** preview does not link findings, so its distribution can show Unowned for findings that create then
records as owned. Proposal: a link-then-preview POST.

*Mixed-team ticket batching* uses `/api/tickets/preview` with the CVE and component IDs and shows one batch per team.
It depends on Part 5.

**Schema impact:** next tenant migration.
- `investigations`: add `lead_principal_id` and `coordinating_team_id`. `assigned_to` stays read-only as history.
- `investigation_runbook`: add `lead_principal_id`.
- New table `investigation_action_evidence`: action type (NOTIFY_EXPORT, CAMPAIGN_LAUNCH, TICKET_BATCH, EXCEPTION),
  team ID, assignment IDs, finding count, export hash, actor.

**Writers and readers**
- Writers: `InvestigationService` and `InvestigationRunbookService`, the campaign and ticket services, and the new
  evidence writer.
- Readers: the workbench screens and `CveInvestigationAiSummaryService`. The summary must take server-resolved team
  facts, not owners sent by the browser.

**Tests**
- Postgres ITs: coverage buckets under each authority state, finding creation not stamping `owner_group` once
  canonical, evidence rows written.
- Frontend tests: the picker, the dialog and the batch preview.

**Rollback:** the campaigns read wave covers coverage and campaign launch; the tickets wave covers batching. The new
columns are additive, so the old UI keeps reading `assigned_to`.

**Pilot scope:** the lead and coordinating team do not depend on it. If every domain is LEGACY, coverage shows Pending
migration and tickets use the legacy path.

**Legacy data:** none to migrate. Existing `assigned_to` and `lead_analyst` values stay as read-only history text.

## Part 4. Exceptions and false positives (data and status design)

**Recommended model: no new finding status.**
- Keep SUPPRESSED as the one "not remediating" status and add a typed `findings.exception_type`:
  - DEFERRED
  - FALSE_POSITIVE (no expiry required; reopened by new evidence or explicitly)
  - ACCEPTED_RISK (requires expiry, compensating control and justification)
- `CanonicalSuppressionMutationService` stays the only writer, and the expiry and reopen jobs keep working.
- `CampaignOutcomeClassifier` (both the Java and SQL forms) maps SUPPRESSED plus the type to the FALSE_POSITIVE,
  ACCEPTED_RISK and SUPPRESSED outcomes. That fixes the zero FALSE_POSITIVE bucket.
- The rule engine writes `AUTO_SUPPRESSED_BY_RULE`, or the classifier stops reading it.
- The existing AUTO_CLOSED with `MANUAL_ACCEPTED_RISK` path stays readable as legacy.
- **Alternative:** add FALSE_POSITIVE to the status check instead. That touches every status reader, so it is not
  recommended.

**Governed requests for every finding kind.**
- Remove the CRYPTO-only guard and add `exception_type` to `finding_suppression_requests`.
- Make the policy per kind and severity in a new `finding_exception_policy` table: maximum days, whether a request is
  required, whether a different approver is required. CRYPTO keeps today's stricter rules, seeded from
  `cbom_tenant_settings`. For vulnerability and AI findings, the default keeps today's direct-suppression roles.

**AI**
- Fix the exposure page: "Mark false positive" commits a canonical FALSE_POSITIVE on the exposure's finding.
- The FALSE_POSITIVE disposition in `finding_reviews` stays as evidence; the decision goes through the common lifecycle.
- **Decision needed:** whether policy artifact overrides (`ai_grid_policy_artifact_overrides`) get expiry and approval.

**Campaigns**
- Add a status check, `expires_at` and a scheduled EXPIRED.
- Page the member picker beyond 200.
- An explicit "also apply to the finding" action calls the common lifecycle. Campaign exceptions stay campaign-local
  otherwise.

**Other fixes in this part**
- Add `decisionState` to the workflow update request, so "Under Investigation" works.
- Give org-wide CVE suppression a UI in the workbench under its own permission.
- Retire the unwritten BOM workflow values ACCEPTED_RISK and FALSE_POSITIVE, or map them.
- Record owner snapshots on the direct-suppression event as well as on requests (§6.14 rule 7).
- Reject ownership predicates in suppression rules (MVP §6.14, §8.5). Nothing rejects them today, and
  `FindingsScoreService:162` exposes `ASSET.owner` to rule conditions. New or edited rules that use an owner field get
  a 400. Stored test rules that use an owner field are skipped by the nightly run and are deleted and reseeded.

**Schema impact:** next tenant migration.
- `findings.exception_type`
- `finding_suppression_requests.exception_type`
- the new `finding_exception_policy` table
- on `campaign_exceptions`: the status check, which needs a data check first because there is no constraint today, and
  `expires_at`
- owner-snapshot columns on the suppression event

**Writers and readers**
- Writers: the canonical suppression service, the request service, the rule engine, the campaign exception service and
  the AI disposition path.
- Readers: the classifier, the finding list and detail screens, the CBOM counts, the dashboards and the exports.

**Tests**
- Postgres ITs for each kind: request, approve, expire and reopen.
- The FP bucket counts correctly.
- Ownership changes never change exception state, and exceptions never change ownership.
- The CRYPTO rules are unchanged.

**Rollback:** the new columns are additive and can be null, which means legacy behavior. The policy table defaults to
today's behavior.

**Pilot scope:** independent of it. Exception state is not ownership. Only the owner snapshots are null while a domain
is LEGACY.

**Legacy data:** none to migrate. Existing `FALSE_POSITIVE:` suppressions and unknown campaign exception statuses are
test data. They are deleted and reseeded if they block the new checks.

## Part 5. Routing preview hash on every CVE ticket caller

**Scope**
- One shared `CveTicketRoutingDialog` that previews, shows batches, creates with the hash and handles the 409
  `TICKET_ROUTING_CHANGED` re-preview.
- Callers:
  - **Findings bulk action:** one preview per CVE, with the exact component IDs create will send, or the hash won't
    match.
  - **Finding detail:** "+ Create Incident" folds into `FindingTicketDialog`.
  - **Vuln Repo CVE assets.**
  - **The workbench.**
- Add `routingHash`, `selectedAssignmentGroup`, `assignmentGroupOverride` and `overrideReason` to the frontend CVE
  ticket type.
- Backend: override per batch. `Choice` gets a map from batch key to override, the digest includes it, and every
  override is audited.
- **Configurations auto-finding rules:** a user starts the run, but it loops over many CVEs, so a dialog per CVE isn't
  practical. Each CVE is previewed. If every finding routes, its tickets are created with the hash; otherwise the CVE is
  skipped and reported in the run summary. No unattended server mode is needed.
- **AI tickets:** `AiGridFindingIncidentController` stays on the legacy path until AI_GRID is canonical.

**Schema impact:** none expected. The existing per-finding audit row already records the override reason.

**Writers and readers**
- Writers: `TicketingService` and `TicketRoutingService`, plus the existing per-finding audit rows.
- Readers: the five callers above.

**Tests**
- Backend: a hash mismatch when component IDs differ, the per-batch override digest, and the unattended mode.
- Frontend tests for each caller.

**Rollback:** with the tickets wave off, preview returns `canonical=false` and each caller keeps its current behavior.

**Pilot scope:** needed only before a tenant joins the tickets wave, which requires CORE canonical. Under an all-LEGACY
pilot it stays latent.

**Legacy data:** none.

## Part 6. Final consumer wave

**Scope**
- **AI read wave:** add `app.ownership.read-waves.ai`. Move these readers onto the adapter:
  - `AiGridApiService` rows
  - AI inventory and detail, findings, exposures and their priorities
  - the coverage projection's `owner_name`
  - `AiGridRunMetricsService`, `AiGridR2CertificationService`, `AiExposureIntelligenceService` and
    `AiGridReconciliationService`
- **Findings list:** the projection gets `owner_team_id` and `ownership_status`, or joins the adapter. Owner-group
  filters go through the adapter. The `FindingFilterSpecifications` LIKE filters are retired behind the findings wave.
- **Saved queues:** understand `ownerTeamId`, plus the data migration below.
- **Scoring:** the `ASSET.owner` predicate is evidence only; it is never an ownership authority.
- **Jira:** the body shows the Scoutgrid owner team and the routed group separately.
- **AI summary and DOCX:** use resolved team facts; the hardcoded owners are removed.
- **Dashboards:** new ownership coverage and conflict widgets, and exception dashboards that can be split by current
  owner team.
- **Exports:**
  - role gating, auditing and watermarks for any export that includes owner or PII;
  - the current owner and the owner at decision as separate fields;
  - audit the CVE report export.
- **Quality pass:** accessibility and visual regression across all the ownership screens.

**Schema impact**
- Possibly the projection columns, in a tenant migration.
- Saved queues live in the platform schema, so their migration is a platform migration or a job.

**Writers and readers**
- Writers: the projection refresh, if the new columns are added, and the saved-queue migration job.
- Readers: everything in the Scope list.

**Tests:** contract tests for each consumer under each authority state (§15.4), a rollback test for each wave, and
query and SLO evidence.

**Rollback:** turn off each wave individually.

**Pilot scope:** depends on it. If every domain is LEGACY, these consumers show Pending migration and nothing changes
for users.

**Legacy data:** none to migrate. Saved queues with `ownerGroup` or `supportGroup` are rejected on save once the
findings wave is canonical, and test queues are reseeded. `ownership_rules` are removed at cleanup (§16.7) without a
data plan.

## Dependency order

0. **Decisions first:** the pilot scope; the migration numbers; and a phase-0C contract doc covering Entra and Okta,
   the AI subjects and adapter, the exception model, and the workbench storage, approved like phase-0B.
1. **Part 5 and the Part 4 backend model in parallel.** Both are small or pilot-independent, and both unblock later
   work. Part 5 unblocks the tickets wave for every screen.
2. **Part 1 as its own track**, any time. Enabling it on a deployed tenant is blocked on the KMS wrapper.
3. **Part 3**, after Part 5 (ticket batches) and Part 4 (exception panels and org-wide CVE suppression). It reuses the
   Release 2 campaigns.
4. **Part 2 dark** (subjects, producer, adapter, qualification) can start after step 0 in parallel with Part 3. The
   switch comes after Part 4, because AI exceptions use the common lifecycle, and after a canary rehearsal.
5. **Part 6 last**, after Part 2's switch and all other waves.

**Migration footprint:** about 3–4 tenant migrations (Parts 4, 2, 3 and maybe 6) and at most one platform migration
(saved queues). Each one updates the four places that must agree: `TenantSchemaCompatibility`, `application.yml`,
`application-prod.yml` and `MigrationCatalogTest`.

## Summary

| Part | Depends on the pilot-scope decision |
|---|---|
| 1. Entra and Okta | No (enabling it on a deployed tenant is blocked on KMS) |
| 2. AI Grid | Yes, if AI Grid is in the pilot |
| 3. Workbench | Partly (coverage and tickets) |
| 4. Exceptions and false positives | No |
| 5. Routing hash | Only for the tickets wave |
| 6. Final consumer wave | Yes |

No part migrates legacy data: all data is disposable test data.

## Open decisions

1. **Pilot scope:** all domains LEGACY with read waves off, or CORE canonical.
2. **False-positive model:** a typed `exception_type` on SUPPRESSED (recommended), or a new FALSE_POSITIVE status.
3. **Directory claims:** whether Entra and Okta groups produce ownership claims. Recommended: no, which is a
   deviation from MVP plan §6.8 and §6.9 that must be approved. If it is rejected, the target subject must be defined
   first.
4. ~~**AI confirmed owners**~~ Resolved: dropped as §6.12 says, because they are test data.
5. **AI-BOM findings:** whether they stay under CORE. Recommended: yes.
6. ~~**Configurations auto-rules**~~ Resolved: preview each CVE and skip unroutable ones; no unattended mode (Part 5).
7. **Migration numbers:** confirm them once the hardening branch has settled.
