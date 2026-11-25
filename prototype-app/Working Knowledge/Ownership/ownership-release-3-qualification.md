# Ownership Release 3: qualification, enablement and runbooks

This document collects the Release 3 evidence per workstream. Each section is self-contained. Release 2 evidence and the
rollback and enablement order it defines stay in [ownership-release-2-qualification.md](ownership-release-2-qualification.md).

**How to read the status column.**

- **Automated** means a test in this repository exercises the gate and passed on the Release 3 branch.
- **Measured locally** means a script or gated test was run on a developer machine against a local PostgreSQL and a fake
  provider. The numbers are real, but they are not production numbers.
- **OPEN** means it needs a real tenant, a real key service or a deployed environment, and nothing here proves it.

## AI Grid (E4)

Domain `AI_GRID` is switchable per tenant. A tenant stays LEGACY until an admin starts dark qualification and accepts
the report. Nothing here changes a tenant that has not been switched.

### Gates (each must read 0)

| Check | Meaning |
| --- | --- |
| `coreNotCanonical` | CORE is not yet CANONICAL. |
| `unregisteredAiSubjects` | Active AI artifacts and ACTIVE AI systems with no ownership subject. |
| `aiLinkBacklog` | AI_POSTURE and AI_EXPOSURE findings still waiting for a subject link. Findings whose targets resolve to different owners are conflicts, reported as evidence, not counted here. |
| `recentAiProducerAnomalyHolds` | PRODUCER_ANOMALY items for `AI_GRID` seen in the last 24 hours, open or closed. |
| generic gates | The same gates as CORE and CLOUD_BOM, including `openProducerAnomalies`. |

### Evidence (reported with the hash, not gates)

- `evidence.aiUnregisteredSubjects`, `evidence.aiLinkBacklogFindings`
- `evidence.aiCompareMismatches`: active artifacts whose legacy `owner_name` differs from the effective team name
  (alias-aware). The qualification comparison is this artifact comparison, not the asset one.
- `evidence.linkConflictFindings` (from E2): AI findings with several targets of different owners. Reported, does not
  block.

### OPEN items (cannot be measured locally)

- **AI_GRID canary tolerance for `evidence.aiCompareMismatches`: OPEN.** No number is set. The mismatch count is
  reported and gates nothing until the canary fixes a tolerance (phase-0C §2).
- **Live numbers: OPEN.** Backlog, mismatch and conflict counts on a real tenant are not measured yet.

- **Prerequisite (RESOLVED by F1): the AI read wave.** AI lists and details, the action queue, coverage OWNER, the system
  finding rows, the run metrics and the R2 `OWNER_AND_SLA_ROUTING` gate read the canonical team and status through
  `OwnershipReadAdapter` when `app.ownership.read-waves.ai` includes the tenant (or `*`) and AI_GRID is CANONICAL. With the
  wave empty, or the domain LEGACY or DARK, every reader keeps the legacy `owner_name` and `owner_group` text, so emptying
  the wave is the rollback. Enable the wave for a tenant together with go, because once the legacy writes stop
  `owner_name` freezes and new findings get a null `owner_group`. During the 24-hour wave observation watch the counter
  `ownership.ai.read.legacy_label_mismatch` (tag `tenant`): it counts artifact reads whose legacy owner label differs from
  the canonical team.

### Switch

DARK to CANONICAL needs the `reportHash` of a passing report. On go, the subjects holding `AI_GRID` claims are queued
for re-resolution, so claims published while dark start counting. After go the rollback window is closed.

## Directory sources (D5)

Scope: Entra ID (D3) and Okta (D4) directory sync, with ServiceNow (Release 2), on one scheduler, with metrics, alerts,
runbooks and the MVP §13 service levels. Entra and Okta read people, groups and memberships only. They create no ownership
claims.

### 1. Scheduling

`DirectorySyncScheduler` is the single scheduled entry for every kind. It runs every five minutes (UTC, cron property
`app.ownership.servicenow.directory-sync.cron`, a name kept from Release 2) and is skipped on `api` and
`schema-migrator` nodes. Each tick walks the active tenants and, for each kind whose switch is on, runs the tenant's
enabled sources that have a queued or due run. A source is due when its own schedule (15 minutes to 7 days, default 24
hours) has passed since its last run. A failing tenant or source never stops the next.

| Kind | Switch (default off) |
|---|---|
| ServiceNow | `app.ownership.servicenow.directory-enabled` |
| Entra ID | `app.ownership.entra.directory-enabled` |
| Okta | `app.ownership.okta.directory-enabled` |

`ServiceNowDirectorySync` and the interim `ExternalDirectorySync` no longer carry a schedule. `ServiceNowDirectorySync`
remains as the ServiceNow entry for `runForTenant` and `runSource`. Maximum run time is
`app.ownership.servicenow.directory-sync.max-run-duration` for ServiceNow and
`app.ownership.external-directory-sync.max-run-duration` for Entra and Okta (both PT4H).

A run never starts without an explicit tenant: `DirectoryProviderSync.requireExplicitTenant` throws, and the single writer
(`DirectoryService`) refuses when the thread has no tenant, including in platform mode. Directory PII is written only
through `TenantDataCipher`, and every write fails with 503 while the tenant key is not ready.

A source that fails three runs in a row moves to ERROR and is no longer run. Pause it, fix the cause, then resume (see
runbook 3).

### 2. Metrics

Micrometer, through the existing `MeterRegistry` pattern (`DirectorySyncMetrics`). Tags are the tenant ID (`tenant`), the
source kind (`kind`: `SERVICENOW`, `ENTRA`, `OKTA`) and, on counters, a fixed outcome word (`outcome`). No name, email,
source ID or error text is ever a tag. A test asserts the tag keys and values against an allow-list
(`DirectorySyncMetricsTest.metricsCarryNoPii`). The per-source health and last error stay on the identity source, which
already carries states and codes only. No new endpoint was added.

| Metric (Micrometer name) | Type | Meaning |
|---|---|---|
| `ownership.directory.sync.runs` (`outcome`: APPLIED, PARTIAL, FAILED, CANCELLED) | counter | Finished runs |
| `ownership.directory.sync.last.attempt.timestamp.seconds` | gauge | Epoch seconds of the last attempt in this process |
| `ownership.directory.sync.last.success.timestamp.seconds` | gauge | Epoch seconds of the last APPLIED run in this process |
| `ownership.directory.sync.last.duration.seconds` | gauge | Duration of the last run |
| `ownership.directory.sync.cursor.age.seconds` | gauge | Seconds since the stalest enabled source last succeeded; set on every tick from the database, so it survives restarts |
| `ownership.directory.sync.cursor.age.over.slo.seconds` | gauge | Seconds the stalest source is past its schedule plus 15 minutes; 0 while within the SLO |
| `ownership.directory.sync.records` (`outcome`: fetched, created, updated, deactivated, rejected) | counter | Rows per outcome |
| `ownership.directory.sync.membership.changes` | counter | Memberships added, re-activated or removed |
| `ownership.directory.sync.throttles` | counter | Throttled requests (HTTP 429, 503, or a rate-limit back-off) |
| `ownership.directory.sync.retry.after.seconds` | counter | Seconds the provider told the run to wait |

A Prometheus scrape renders the names with underscores and a `_total` suffix on counters. `updated` includes rows changed
by a complete scan's deactivations; `deactivated` counts those separately.

### 3. Alerts

Three alerts. Thresholds are starting points, to be tuned against the live numbers (OPEN, section 6).

| Alert | Condition | Severity | Runbook |
|---|---|---|---|
| Repeated failure | `ownership.directory.sync.runs{outcome="FAILED"}` increases by 2 or more within 1 hour for a tenant and kind; page at 3 (the source then moves to ERROR) | Warning at 2, critical at 3 | 1, 2, 3 |
| Cursor age above the freshness SLO | `ownership.directory.sync.cursor.age.over.slo.seconds > 0` for 10 minutes | Warning; critical at `cursor.age.seconds` above 24 hours | 1, 2, 3 |
| Mass-deactivation anomaly | `ownership.directory.sync.runs{outcome="PARTIAL"}` increases (the run held a table and paused the source; PARTIAL is set only by an anomaly hold, a time budget or page error gives FAILED and a stop gives CANCELLED); also any open `PRODUCER_ANOMALY` review item for an identity source | Warning; critical if the review item is older than 1 day | 4 |

The anomaly rule is the one from Release 2: a table whose run proposes at least 100 changes and at least 10% of the
source's active rows, or at least 10,000 changes, writes nothing and pauses the source.

### 4. Runbooks

Each is symptom, check, action. A run's error text carries a code (for example `UNAUTHORIZED`, `FORBIDDEN`, `RATE_LIMITED`,
`UNAVAILABLE`, `BAD_RESPONSE`, `RESET_REQUIRED`) and never a body or a credential.

1. **Entra delta token invalid (`410`, `syncStateNotFound`, `RESET_REQUIRED`).**
   - Symptom: the run is promoted to a complete scan, or FAILED with `RESET_REQUIRED` when Graph asks twice in one run.
   - Check: Imports shows the run as a complete scan. Nothing is deactivated until that scan reads every table without a page
     error, so a failed resync deactivates nothing.
   - Action: none for one reset; the next run resumes. If it fails repeatedly, queue a complete sync from the source
     ("sync now", complete), then check that the group scope still exists and that the application permissions are still
     granted. Delta state older than the Graph retention window always resets.
2. **Okta or Entra throttling, or a pagination failure.**
   - Symptom: `retry.after.seconds` and `throttles` rise; runs end FAILED with `RATE_LIMITED` or `UNAVAILABLE` or
     `BAD_RESPONSE`.
   - Check: the client honours `Retry-After` (Entra) or `X-Rate-Limit-Reset` (Okta), capped by the policy's maximum backoff;
     a longer wait fails the page. The cursor advances only per committed page, so the next due run resumes where it
     stopped. A paging link that leaves the validated host fails the run as `HOST_REJECTED`.
   - Action: lengthen the source's schedule, or pause the source to give the provider relief, then resume. For a
     `HOST_REJECTED`, do not widen the host policy; check for a changed org URL.
3. **Credentials invalid or expired (`UNAUTHORIZED`, `FORBIDDEN`).**
   - Symptom: runs FAILED with `UNAUTHORIZED` or `FORBIDDEN`; after three, the source is in ERROR.
   - Check: `FORBIDDEN` names the missing permission: Microsoft Graph application permissions `User.Read.All` and
     `GroupMember.Read.All` with admin consent, or Okta scopes `okta.users.read` and `okta.groups.read` (or a read-only
     administrator for an API token). `UNAUTHORIZED` is a rejected, expired or rotated client secret, private key or token.
   - Action: re-enter the secret (changing the tenant, org URL or client needs the secret again), test the connection, then
     pause and resume the source (ERROR is left through PAUSED). Rotate secrets before expiry: an Entra client secret
     expires at the date set in the app registration.
4. **Mass-deactivation anomaly pause.**
   - Symptom: the source is PAUSED, the run is PARTIAL, a `PRODUCER_ANOMALY` review item names the table and the counts
     (`wouldCreate`, `wouldUpdate`, `wouldDeactivate`).
   - Check: confirm in the provider that the change is real: a group scope edit, a mass offboarding or a licence change are
     real; an emptied Graph response or a wrong filter are not.
   - Action: if real, Resume, which is the approval; the next run skips the check for that table once. If not, fix the
     scope or credentials, and let the next complete scan correct it. Do not resume to clear an error you have not read.
5. **Tenant key unavailable.** Directory writes return 503 and runs do not start. Restore the key; nothing is lost.

### 5. Service levels (MVP §13) and evidence

| Objective | Evidence | Status |
|---|---|---|
| User and group search p95 under 500 ms at 100,000 users | `scripts/perf/ownership/run_directory_benchmark.sh 100000`: see numbers below | Measured locally |
| User and group search p95 under 500 ms at 300,000 users | `run_directory_benchmark.sh 300000`: see numbers below | Measured locally |
| Incremental freshness: 95% of changes within the schedule plus 15 minutes | Gated fake-provider run (below); the alert fires on `cursor.age.over.slo.seconds` | OPEN (11k fake-provider round took 1 s; 300k and live not run) |
| A 300,000-user baseline completes without blocking reads | Gated fake-provider run (below) with a reader searching during the load | OPEN (only the 11k run is recorded; run the 300k command below) |

**Harness.** The Release 1 harness in `backend/scripts/perf/ownership/` only measured the effective-owner walk, so the
directory queries were added to it, with the same conventions (a disposable `ownership_bench_*` database, the real V21
migration, EXPLAIN plus p50/p95, results saved under `results/`). They are manual scripts and never run in a Maven suite:

```
PATH=/opt/homebrew/opt/postgresql@16/bin:$PATH backend/scripts/perf/ownership/run_directory_benchmark.sh 100000 50
PATH=/opt/homebrew/opt/postgresql@16/bin:$PATH backend/scripts/perf/ownership/run_directory_benchmark.sh 300000 50
```

The seed loads people, groups with two memberships per person, and the prefix-search tokens (about 12.5 per person).
Tokens are md5 bytes instead of the tenant HMAC, which has the same size and distribution. Queries repeat
`DirectoryService.searchUsers` (one word, two words, and fetching the people) and `searchGroups`. Reference plans are in
`results/*-directory-100000u.txt` and `results/*-directory-300000u.txt`.

**Search results (local PostgreSQL 16, macOS arm64, 50 samples per query, fresh prefix per sample, budget 500 ms).**

| Query | 100,000 users p50 / p95 / max | 300,000 users p50 / p95 / max | Plan |
|---|---|---|---|
| D1 user search, one word | 0.05 / 0.21 / 0.44 ms | 0.03 / 0.22 / 0.41 ms | index scan on `directory_search_token_lookup_idx`, stops at the limit |
| D2 user search, two words | 1.95 / 4.78 / 6.81 ms | 7.47 / 14.46 / 22.58 ms | two index scans joined on the person (worst case: 2,500 to 7,500 candidates per word) |
| D3 user search and the people found | 0.19 / 2.94 / 5.96 ms | 0.20 / 0.49 / 1.47 ms | index scan, then the primary key per person |
| D4 group search by name prefix | 0.56 / 1.05 / 1.13 ms | 1.36 / 2.78 / 3.08 ms | index scan on `directory_group_name_idx` (10,000 and 30,000 groups) |

All four are far under the 500 ms budget at both sizes. The seed took 23 s (100,000 people, 1.25 million search tokens)
and 76 s (300,000 people, 3.97 million tokens). Caveats: the service fetches each found person with its own query
(about 0.07 ms each in the plan), so add the database round trips of up to 100 lookups on a deployed database; the
harness measures server time, not the application or the network. The tokens are md5 stand-ins for the tenant HMAC.
Both gaps are part of the OPEN deployed-database row in section 6.

**Fake-provider run.** `DirectoryScaleBenchmarkPostgresIntegrationTest` runs at 500 people as a smoke test in every normal run (CI rejects skipped integration tests); pass `-Ddirectory.perf=true` for the benchmark size:

```
mvn -Ppostgres-it verify -Dtest=NoSuchTest -Dsurefire.failIfNoSpecifiedTests=false \
  -Dit.test=DirectoryScaleBenchmarkPostgresIntegrationTest -Ddirectory.perf=true -Ddirectory.perf.users=300000
```

It loads the baseline through the real engine (anomaly gate, per-row transactions, tenant ciphertext) from an in-memory
provider while a reader thread searches people and groups every 20 ms, then runs one incremental round over 1% changed
people and writes `target/directory-scale-benchmark.txt`.

**Recorded gated run (11,000 users, 1,100 groups; the only run on disk).** Fake provider, local PostgreSQL, through the real
engine. Baseline: state APPLIED, 11,000 created, 0 rejected, 143 s, about 77 rows/s, and 2 anomaly approvals were needed
(held tables users and groups). A reader searching people and groups every 20 ms during the load took 4,458 samples:
p50 1.3 ms, p95 16.8 ms, max 108.6 ms, so reads stayed unblocked at this size. Incremental round (1% of people changed,
110 updated): 1 s, so freshness is the 300 s schedule plus about 1 s against an SLO of schedule plus 900 s. This is an
11k-user run, not the 300k baseline, and a fake provider, not a live one.

To record the 300,000-user baseline, run it when the database is free (at about 77 rows/s it takes over an hour; more
anomaly approvals may be needed than at 11k):

```
mvn -Ppostgres-it verify -Dtest=NoSuchTest -Dsurefire.failIfNoSpecifiedTests=false \
  -Dit.test=DirectoryScaleBenchmarkPostgresIntegrationTest -Ddirectory.perf=true -Ddirectory.perf.users=300000
```

### 6. Scorecard and what stays OPEN

| Row | Evidence | Status |
|---|---|---|
| Entra and Okta on one schedule behind per-kind switches, off by default | `DirectorySyncSchedulerTest`, `DirectorySyncSchedulerPostgresIntegrationTest` (`schedulerRunsEachEnabledKindOnce`, `flagOffSkipsKind`) | Automated |
| Three failures set ERROR | `threeFailuresSetErrorState` | Automated |
| A run without a tenant fails closed and writes nothing (MVP §11 test 4) | `schedulerWithoutTenantContextFailsClosed`, `directorySyncWithoutTenantContextFailsClosed` | Automated |
| Metrics carry no PII | `DirectorySyncMetricsTest.metricsCarryNoPii` | Automated |
| A partial Graph delta row never nulls a stored email or reactivates a disabled user | `aPartialDeltaRowKeepsAStoredEmailAndADisabledUserInactive` | Automated |
| Search p95 under 500 ms at 100,000 and 300,000 users | section 5 | Measured locally |
| Alerts configured in the monitoring system and exercised | section 3 defines them; none are deployed | OPEN |
| Runbooks exercised by an operator | section 4 | OPEN |
| A real Entra tenant: consent, scope, group filter, delta round trips, 410 reset, throttling | steps below | OPEN |
| A real Okta org: service app with private-key JWT, scopes, system log of reads, rate limits | steps below | OPEN |
| Incremental freshness against live Entra and Okta (95% within schedule plus 15 minutes) | needs live change traffic | OPEN |
| Search p95 on a deployed database (real tenant HMAC tokens, production instance size, concurrent load) | local numbers only | OPEN |
| Deployed KMS tenant-key wrapper | none yet (see Release 2 qualification, section 5) | OPEN |

**Live qualification steps (real, authorized tenants).** Use a test tenant first, with the switches on for that tenant's
deployment only.

1. Entra: register an app, add the Microsoft Graph application permissions `User.Read.All` and `GroupMember.Read.All`, grant
   admin consent, create a client secret. Okta: create an API Services app with private-key JWT and grant
   `okta.users.read` and `okta.groups.read` (or use a read-only administrator's API token).
2. Ownership, Sources: configure the source, test it, preview (admin only, audited), enable. Confirm the first run is the
   baseline load and the counts match the provider's.
3. Change a department, disable a user, add and remove a group member in the provider. Confirm the next due run applies
   each, that a disabled user stays INACTIVE through an unrelated edit, and that `cursor.age.over.slo.seconds` stays 0.
4. Force a reset: wait out or invalidate the delta state, and confirm the run is promoted to a complete scan and nothing is
   deactivated before it completes.
5. Remove 10% or more of the scope and confirm the source pauses with a `PRODUCER_ANOMALY` item, and that Resume applies it.
6. Revoke the secret and confirm three failures leave the source in ERROR with a code and no secret in the text.
7. Record search p95 on the deployed database at the tenant's size, and the incremental freshness distribution for a week.

## Release 3 scorecard (F7, MVP §18)

Branch evidence is from `feat/ownership-release-3-lane-e` on November 24, 2026. Rows not built in Release 3 (legacy
removal, the security penetration test, PII purge) belong to cleanup (§16.7) or to the deployment block and say so.

| §18 category | Evidence | Status |
|---|---|---|
| Identity: Entra and Okta journeys | `EntraDirectorySyncPostgresIntegrationTest`, `OktaDirectorySyncPostgresIntegrationTest` (`oneEmailAcrossEntraAndOktaIsOnePersonWithTwoIdentities`), `DirectoryLinkingPostgresIntegrationTest` (`twoIdentitiesOfOneSourceSharingAnEmailNeverMergeIntoOnePerson`), the Entra source browser journey | Automated against mocks and fakes; a real Entra tenant and Okta org are OPEN |
| Producers: AI Grid claims | `AiGridOwnershipProducerPostgresIntegrationTest` (exact team or alias, unmapped values as review items, anomaly hold, nothing published while LEGACY) | Automated |
| AI inventory: one assignment model | `AiSubjectAdapterPostgresIntegrationTest`, `AiGridOwnerAuthorityPostgresIntegrationTest` (canonical confirm creates a manual claim, no `owner_group`), `AiOwnershipReadWavePostgresIntegrationTest`, the AI artifact assignment browser journey | Automated |
| AI findings: registered target, multi-target conflict, no runtime | `Release3JourneysPostgresIntegrationTest#journey14_…` (posture to PRIMARY artifact, exposure to AFFECTED system, CONFLICT read, runtime endpoints 410), `FindingSubjectAdapterPostgresIntegrationTest` | Automated; journey 14 found and fixed a false Unowned (commit `92e98df2`) |
| Exceptions | `Release3JourneysPostgresIntegrationTest#journey15_…`, `#journey18_…`, `OwnershipExceptionJourneysPostgresIntegrationTest#journey16_…`, `FindingExceptionWorkflowControllerPostgresIntegrationTest#ownerChangeAfterFalsePositiveKeepsExceptionAndSnapshot`, `FindingExceptionPolicyPostgresIntegrationTest`, `CampaignExceptionLifecyclePostgresIntegrationTest`, the finding false-positive browser journey | Automated |
| Suppression rules | `SuppressionRuleOwnershipPredicatePostgresIntegrationTest` (ownership predicates rejected, non-ownership lifecycle unchanged) | Automated; the shared matcher surviving legacy removal is a cleanup (§16.7) gate |
| CVE investigation | `InvestigationOwnershipPostgresIntegrationTest`, `OwnershipExceptionJourneysPostgresIntegrationTest#journey20_…`, `Release3JourneysPostgresIntegrationTest#journey19_…`, `CveOwnershipCoveragePostgresIntegrationTest`, the workbench-to-tickets browser journey | Automated |
| Ticket | `TicketRoutingPostgresIntegrationTest` (per-batch override, preview and create see different findings gives 409, mixed domains use the legacy path, `onlyTheMvpOverrideRolesMayOverrideRouting`), `Release3JourneysPostgresIntegrationTest#journey21_…`, `TicketAuthorizationPostgresIntegrationTest` | Automated |
| Isolation | `Release3TenantIsolationPostgresIntegrationTest` (MVP §11 tests 1–12 for every Release 3 table and controller, 59 tests); `schedulerWithoutTenantContextFailsClosed`; `CampaignExceptionExpiryJob` refuses to run without a tenant | Automated |
| Cutover: AI_GRID switch and AI wave rollback | `Release3JourneysPostgresIntegrationTest#journey22_…` (one writer in LEGACY, DARK and CANONICAL; emptying the AI wave restores the legacy shape and keeps claims), `OwnershipCutoverPostgresIntegrationTest` | Automated; the canary rehearsal and its tolerance are OPEN |
| Performance (§13) | see "Release 3 service levels" below | **Not passing:** CVE coverage passes (100,000) and AI single-subject and list reads pass; the AI owner filter and AI coverage miss at 250,000. The fix on `fix/ownership-ai-cached-filter` passes its four ITs (November 25) but its benchmark was not run, so the budgets stay unproven (OPEN). CVE coverage at 300,000 and inventory coverage at 5M rows not run (OPEN) |
| Accessibility | the four browser journeys with axe and keyboard checks (see "Browser journeys and accessibility") | Automated (journeys, axe, keyboard); pinned-image visual comparison and screen-reader checks OPEN |
| Operations | metrics, alerts and runbooks (directory section 2–4, runbooks below) | Defined; none deployed or exercised by an operator (OPEN) |
| Security | STRIDE review below; deployed KMS authentication and the penetration test | STRIDE done; KMS and penetration test OPEN |
| Legacy removal | not Release 3: §16.7 cleanup removes the legacy endpoints, writers and UI | Not started (cleanup) |

### §17.3 journeys named by F7

| # | Journey | Test |
|---|---|---|
| 4 | Entra and Okta sync with one canonical person and several external identities | `OktaDirectorySyncPostgresIntegrationTest#oneEmailAcrossEntraAndOktaIsOnePersonWithTwoIdentities`, `EntraDirectorySyncPostgresIntegrationTest#sameEmailFromServiceNowAndEntraLinksOnePerson` |
| 14 | AI posture and exposure findings resolve the intended AI target; conflict on differently owned primaries; runtime APIs 410 | `Release3JourneysPostgresIntegrationTest#journey14_aiFindingsResolveTheirIntendedTargetConflictOnDifferentlyOwnedPrimariesAndRuntimeIsGone` |
| 15 | Direct and requested suppression, false positive and accepted risk keep ownership and owner-at-decision snapshots | `Release3JourneysPostgresIntegrationTest#journey15_everyExceptionPathRetainsOwnershipAndRecordsTheOwnerAtDecision` |
| 16 | Expiry or reversal reopens under the current owner | `OwnershipExceptionJourneysPostgresIntegrationTest#journey16_expiredSuppressionReopensUnderTheCurrentOwnerAndKeepsTheDecisionSnapshot` |
| 17 | An owner change while suppressed changes the effective owner, not the exception | `FindingExceptionWorkflowControllerPostgresIntegrationTest#ownerChangeAfterFalsePositiveKeepsExceptionAndSnapshot`, and the second half of journey 15 |
| 18 | AI and BOM/CBOM exception workflows keep their canonical targets and type-specific gates | `Release3JourneysPostgresIntegrationTest#journey18_aiAndBomExceptionWorkflowsKeepTheirCanonicalTargetsAndTypeSpecificGates` |
| 19 | One CVE across several teams shows every bucket plus Unowned and Conflict, and never owns the CVE | `Release3JourneysPostgresIntegrationTest#journey19_oneCveShowsEveryTeamBucketPlusUnownedAndConflictWithoutOwningTheCve` |
| 20 | CVE findings derive their owner from the subject; lead and coordinator do not overwrite it | `OwnershipExceptionJourneysPostgresIntegrationTest#journey20_cveFindingsKeepTheirCanonicalOwnerWhenALeadAndCoordinatorAreNamed` |
| 21 | Notification, campaign and mixed-team ticket previews use stable IDs and keep exception decisions | `Release3JourneysPostgresIntegrationTest#journey21_notificationCampaignAndTicketPreviewsUseStableIdsAndPreserveExceptionDecisions` |
| 22 | The AI_GRID switch prevents overlapping writers; the AI wave rolls back without discarding claims | `Release3JourneysPostgresIntegrationTest#journey22_aiGridSwitchKeepsOneWriterAndTheAiReadWaveRollsBackWithoutDiscardingClaims` |

Journey 22 empties the AI wave at runtime by swapping the adapter's parsed wave set; in production the wave is a
configuration value read at start, so the rollback is a configuration change plus a restart.

### Browser journeys and accessibility (F7 Steps 1–2)

Fixture-backed journeys in `frontend/e2e/`, run with `node e2e/run.mjs journeys` against the built UI 2 artifact. Each
axe check fails on any violation not already in `e2e/axe-baseline/ui2.json` for that route, theme and width; each keyboard
check covers focus on open, Tab staying inside and wrapping, the named controls being reachable, and Escape returning focus
to the opener (`e2e/journey-a11y.mjs`).

| Journey | File | Asserts |
|---|---|---|
| CVE workbench to tickets | `e2e/cve-journey.mjs` | owner coverage by team plus Unowned; the preview carries the CVE and the selected component IDs; one batch per team with its group; create sends the preview's `routingHash` and the same component IDs; axe on the ownership section and the dialog; dialog keyboard |
| Finding false positive | `e2e/findings-journey.mjs` | justification required; the PUT sends `SUPPRESSED` with `exceptionType: FALSE_POSITIVE` and no expiry; the Exception panel shows the type and "No expiry"; axe on the dialog and the page; dialog keyboard |
| AI artifact assignment | `e2e/inventory-journey.mjs` | canonical AI_GRID card shows "No owner team"; assign a team with a reason through preview and confirm; the body is `{teamId, reason, expiresAt: null}` with an Idempotency-Key; axe on the page and the dialog; dialog keyboard |
| Configure an Entra source | `e2e/connect-journey.mjs` | permissions text shown; save disabled until a secret is entered; the secret field is a password field and never shown; POST body kind ENTRA without echoing the secret; test shows user and group counts; axe on the panel and both dialogs; dialog keyboard |

**Run on November 24, 2026:** 6/6 journey files passed in both themes (findings 83, cve 122, connect 156, inventory 124,
governance 168, experience 264 checks), with no unexpected API call. Axe found one new Release 3 violation, heading order
on the Ownership and Owner coverage cards, fixed in `3ab81fce`. The workbench asset table keeps its existing `label`,
`select-name` and `empty-table-header` entries, which the baseline already lists for the dedicated assets route.
Before this work every journey file failed, because recent endpoints had no fixtures; those fixtures were added in
`d6a538a3`.

**Not run here (OPEN):** the pinned-image screenshot comparison and the full route sweep. Docker is not available on this
machine and visual baselines are only comparable inside `mcr.microsoft.com/playwright:v<pinned>`, so the run used a local
Chromium 1243 headless shell. Run `npm run e2e:visual` and the on-demand sweep in the pinned image (the `frontend-e2e-sweep`
workflow) and review any diff before release. No baseline was updated.

### Release 3 service levels (F7, MVP §13)

Measured locally on November 24, 2026 (PostgreSQL 16, macOS arm64, 20 samples per query) with new manual scripts in
`backend/scripts/perf/ownership/`: `run_ai_benchmark.sh <subjects> <runs>` (seed `ai_seed.sql`, queries `ai_queries.sql`)
and `run_cve_coverage_benchmark.sh <occurrences> <runs>` (seed `cve_coverage_seed.sql`, queries
`cve_coverage_queries.sql`, with the statements rendered from the compiled `OwnershipReadAdapter.coverageSql` by
`render_coverage_sql.sh`). Each run uses a disposable `ownership_bench_*` database with the full tenant schema
(`bench_full_schema.sh`) and 5,000,000 background ownership subjects and cache rows (the expected tenant's occurrence
count; the 3x runs keep 5 million rather than 15 million). Results are under `results/`.

| Query | Size | p50 / p95 / max | Budget | Result |
|---|---|---|---|---|
| AI inventory owner-team filter, list page (live walk) | 250,000 | 2,766 / 3,183 / 3,272 ms | 750 ms | **MISS** |
| AI owner-team filter, total count | 250,000 | 2,705 / 3,137 / 3,150 ms | 750 ms | **MISS** |
| AI status filter (UNOWNED), list page | 250,000 | 3,543 / 6,102 / 6,924 ms | 750 ms | **MISS** |
| AI coverage counts, cache off | 250,000 | 4,066 / 4,392 / 4,432 ms | 1,000 ms | **MISS** |
| AI coverage counts, cache on (hash join over the whole cache) | 250,000 | 2,490 / 2,841 / 2,978 ms | 1,000 ms | **MISS** |
| AI single-subject resolution | 250,000 | 2.0 / 3.0 / 5.9 ms | 250 ms | PASS |
| AI list-page owner envelopes (50 artifacts) | 250,000 | 16 / 36 / 49 ms | 250 ms | PASS |
| AI owner-team filter, list page | 750,000 | 10,019 / 12,361 / 12,368 ms | completes | completes; **MISS** on budget |
| AI owner-team filter, total count | 750,000 | 10,849 / 15,357 / 16,708 ms | completes | completes |
| AI status filter (UNOWNED) | 750,000 | 10,488 / 11,353 / 11,775 ms | completes | completes |
| AI coverage, cache off / cache on | 750,000 | p95 14,716 / 3,831 ms | completes | completes |
| AI single-subject resolution / list envelopes | 750,000 | p95 4.1 / 54 ms | 250 ms | PASS |
| CVE ownership coverage statement, cache on | 100,000 | 498 / 643 / 824 ms | 1,000 ms | PASS |
| CVE coverage service total, cache on (known-CVE check, coverage, team names) | 100,000 | 485 / 848 / 965 ms | 1,000 ms | PASS |
| CVE coverage statement, live walk (cache off, the default) | 100,000 | 1,344 / 1,450 / 2,459 ms | 1,000 ms | MISS (the budget is "cached/projected") |

Seed times: AI 771 s (250,000) and 1,060 s (750,000); CVE 913 s (100,000).

**Why the AI rows miss.** The AI owner filter runs the live effective-owner walk once per artifact through a correlated
subquery, even with the cache on, and the cached coverage count is planned as a parallel hash join that scans the whole
5-million-row cache to count about 250,000 artifacts. The single-subject and list-page reads are far under budget.

**Fix written; ITs pass, benchmark not run (OPEN).** Branch `fix/ownership-ai-cached-filter` holds a change to `OwnershipReadAdapter`
that reads the cache for the AI owner filter when it is enabled (a team drives from `ownership_effective_cache_team_idx`;
a status alone probes the cache key per row) and counts AI coverage with one key lookup per artifact (`LEFT JOIN
LATERAL`), plus `AiOwnershipCachedFilterPostgresIntegrationTest`. On November 25 `AiOwnershipCachedFilterPostgresIntegrationTest` (1), `AiOwnershipReadWavePostgresIntegrationTest` (7),
`OwnershipDashboardsPostgresIntegrationTest` (4) and `Release3JourneysPostgresIntegrationTest` (6) passed with no failures. The benchmark has
not been run: a 250,000 run was started and stopped at the owner's direction before it measured anything. `ai_queries.sql` already carries the new shapes (A1c, A1nc, A2c, A2oc and A3c in LATERAL form, with the old plain
join kept as A3c-old). To close this row: run that IT and the AI read-wave, dashboard and journey ITs, then
`run_ai_benchmark.sh 250000 20` and `run_ai_benchmark.sh 750000 20`, and merge the branch if the budgets pass.

**Not run (OPEN):** CVE coverage at 300,000 occurrences (3x); the run was stopped before it finished.

**Enablement consequence.** Even with the fix, the AI filters meet the budget only on the effective cache, as the Release 1
inventory filters do. A tenant gets `APP_OWNERSHIP_EFFECTIVE_CACHE_ENABLED=true` before it is added to the AI read wave.

**Risk noted for cleanup.** Inventory coverage uses the same plain join to the cache. Release 1's benchmark had no other
rows in the cache, so it may show the same full-cache scan at production size. Re-measure it with the 5-million background
seed before general availability.

## STRIDE review (F7, MVP §10.5)

Read-only code review of the Release 3 diff on November 24, 2026, covering the Entra and Okta sources, identity linking,
AI claim admission, CVE multi-team aggregation, notification recipient selection and export, the per-batch ticket
override, and the governed exports and dashboards. No High finding. Runtime behavior was not part of the review; the
tests named above cover it.

| Surface | Main threats checked | Result |
|---|---|---|
| Entra and Okta sources | SSRF through the org URL or tenant ID, a paging link carrying the token to another host, redirects and DNS rebinding, TLS, secret disclosure, who may configure | Mitigated: fixed Graph hosts, Okta host allow-list per request, `nextLink`/`deltaLink`/`Link` revalidated, redirects disabled, pinned resolver, secrets in `TenantDataCipher` and redacted, configure is TENANT_ADMIN only, enable needs a bound preview token |
| Identity linking | one provider spoofing or merging people | **Finding 1 (Medium), fixed** (below); cross-source email trust is Low and inherent |
| AI claim admission | a tag claiming a team, mass retagging, approval scope, a legacy writer after cutover | Mitigated: exact team or alias only, anomaly hold and pause, no publish while LEGACY, canonical owner endpoint needs MANUAL_ASSIGN and an idempotency key |
| CVE multi-team aggregation | cross-tenant read, first-owner fallback, stale cache | Mitigated: 404 for another tenant's CVE, buckets by team ID, unlinked findings count as Unowned and are never linked, refreshing subjects kept out of buckets |
| Notification recipients and export | preview and export diverging, recipient PII, injection | Mitigated: export re-hashes the targets (409 `NOTIFICATION_PREVIEW_CHANGED`), only OWNED teams are recipients, the address is never selected, control characters flattened and leading `= + - @` quoted |
| Per-batch ticket override | who may override, preview and create diverging | **Finding 2, fixed** (below); the routing hash is HMAC-signed with a TTL and create recomputes it |
| Governed exports and dashboards | role gating, tenant scope, audit content, formula injection | Mitigated: role check before work, one audit row with counts and references only, `escapeCell` |

Findings and their disposition:

1. **Medium, fixed (`e4db362d`).** Two identities from one source with the same email (Okta allows it) were linked to one
   person, so the second inherited the first one's groups and the person's fields flipped every sync. The second identity
   is now AMBIGUOUS with reason `EMAIL_SHARED_IN_SOURCE`, an admin resolve to that person returns 409, and tenant V90 adds
   a partial unique index on `external_identity (tenant_id, source_id, user_id)`. Test:
   `DirectoryLinkingPostgresIntegrationTest#twoIdentitiesOfOneSourceSharingAnEmailNeverMergeIntoOnePerson`.
2. **Low, fixed (`0631ea9b`).** Any ticket creator, including PLATFORM_OWNER, could override routing. An override now
   needs TENANT_ADMIN, INVENTORY_ADMIN or SECURITY_ANALYST (403 otherwise), and the dialog hides it. INVENTORY_ADMIN
   cannot reach the ticket endpoints; that is an approved deviation (phase-0C §0.2a).
3. **Low, fixed in code, not run (`46767260`).** An AI Grid or cloud anomaly approval now carries a digest of the held run's changes
   (in the kill-switch reason, no migration); the next run consumes it only if it proposes the same changes, otherwise the approval is
   discarded and the gate judges the run again. Tests: `anApprovalIsBoundToTheHeldRunAndNotToWhateverComesNext` in the AI Grid and
   cloud producer ITs. Written and compiled; not executed. An exact match means an approval can lapse if data shifts before the next run.
4. **Low, fixed in code, not run (`ca25edd6`).** `OutboundHostPolicy` keeps Okta host approvals per thread and the client clears them after every
   exchange, so no other request sees them. Test: `OutboundHostPolicyTest#anOktaApprovalBelongsToTheRequestsThreadAndEndsWithIt`. Written and
   compiled; not executed.
5. **Low, fixed in code, not run (`69139bcd`).** The Okta client now fails a 429 whose reset (or Retry-After) is beyond the back-off cap, as Entra does.
   Test: `OktaDirectoryClientTest#rateLimitResetHonored` (updated). Written and compiled; not executed.
6. **Low, accepted.** The routing hash does not cover the override reason (the contract allows this), and the override
   group is free text. The reason is still recorded on every attempt and finding event.

Pen-test focus that remains (MVP §10.5): cross-tenant access, SSRF through the Okta custom-domain allow-list, IDOR on
the new endpoints, CSV injection in the notification and CVE exports, and secret exposure in source views.

## Enablement order (Release 3)

Release 2's order (its section 2) still applies first. Every Release 3 switch is off by default, and the pilot stays
all-LEGACY with waves empty until the KMS tenant-key wrapper exists (decision D1).

1. **Tenant keys.** As in Release 2. Entra and Okta secrets, private keys and directory PII need them.
2. **Entra and Okta.** Set `app.ownership.entra.directory-enabled` or `app.ownership.okta.directory-enabled`. In Ownership,
   Sources: configure, test, preview (audited), enable. The first run is the baseline load. Map ENTRA and OKTA groups to
   teams in Mappings. These sources create no ownership claims (D3).
3. **CORE canonical with the findings and tickets waves.** Release 3 makes every CVE ticket caller send the routing hash,
   so the Release 2 caveat (keep the tickets wave off for workbench users) is lifted once this build is deployed.
4. **AI Grid producer.** Set `app.ownership.ai-grid.producer-enabled`. Claims are evidence until AI_GRID is CANONICAL.
5. **AI_GRID.** Needs CORE CANONICAL. LEGACY to DARK registers AI subjects and links AI findings. Qualify (every gate 0,
   read the `evidence.*` lines, the mismatch tolerance from the canary) and go with the report hash.
6. **AI read wave.** Turn on the effective cache (`APP_OWNERSHIP_EFFECTIVE_CACHE_ENABLED=true`) first; the AI filters meet
   their budget only on the cache. Then add the tenant to `app.ownership.read-waves.ai` together with go, because after go the legacy owner
   columns freeze. Watch `ownership.ai.read.legacy_label_mismatch` for 24 hours.

## Rollback (Release 3)

One row per Release 3 flag and wave. Release 2's rollback table still applies to its own switches.

| What | How | What is kept |
|---|---|---|
| Entra source | Pause or disable the source, or set `app.ownership.entra.directory-enabled=false` (refuses configure, test, preview, enable, resume and sync with 409; pause and disable always work) | Imported people, groups, memberships |
| Okta source | The same, with `app.ownership.okta.directory-enabled=false` | Imported people, groups, memberships |
| AI Grid producer | `app.ownership.ai-grid.producer-enabled=false`, or pause the AI Grid ownership source | Claims already published |
| AI_GRID before go | DARK to LEGACY (`POST /api/ownership/authority/AI_GRID`) | Dark subjects, links and claims |
| AI_GRID after go | Not reversible through the API. Empty the AI wave, pause the producer, forward-fix | All ownership data |
| AI read wave | Remove the tenant from `app.ownership.read-waves.ai` and restart; readers return to the legacy `owner_name` and `owner_group` text (frozen since go) | Claims and assignments (journey 22) |
| Findings, tickets, campaigns, inventory waves | As in Release 2: empty the matching wave | All ownership data |
| Ticket routing hash on CVE callers | Empty the tickets wave; every caller falls back to the legacy create without a hash | Attempts and snapshots |
| Typed exceptions | No flag: the new columns are nullable and null is legacy behavior (phase-0C §3.7) | Exception rows and snapshots |

## Runbooks (Release 3 additions)

Directory runbooks 1–5 are in "Directory sources (D5)", section 4. These cover the rest of MVP §19 for Release 3.

6. **AI Grid consumer rollback.**
   - Symptom: AI lists, details or the action queue show wrong owners after the AI wave is on, or
     `ownership.ai.read.legacy_label_mismatch` keeps rising.
   - Check: the subject explanation (`GET /api/ownership/subjects/AI_ARTIFACT/{id}`) and the producer's review items.
   - Action: remove the tenant from `app.ownership.read-waves.ai` and restart. Claims stay. Fix the mapping or claim, then
     add the tenant back. Remember that the legacy text is frozen at go, so the rollback shows the owner at go, not the
     current one.
7. **AI_GRID canary failure during switch steps 1–4.**
   - Before go (DARK): return to LEGACY. Dark subjects and links stay and are reused on the next attempt.
   - At qualification: a non-zero gate blocks go. `unregisteredAiSubjects` or `aiLinkBacklog` drain through the
     maintenance job; `recentAiProducerAnomalyHolds` clears 24 hours after the last hold; `coreNotCanonical` needs CORE first.
   - After go: no API rollback. Pause the producer, empty the AI wave, correct mappings or claims, and let re-resolution
     converge.
8. **Same-email identities in one source.** An `AMBIGUOUS_IDENTITY` review item with reason `EMAIL_SHARED_IN_SOURCE`.
   Confirm in the provider whether they are two people. Resolve by creating a new person; linking to the existing person
   is refused (409) by design.
9. **Ticket override refused (403).** The caller is not TENANT_ADMIN, INVENTORY_ADMIN or SECURITY_ANALYST. A platform owner
   creates tickets on the derived routing; ask a tenant admin or analyst to override.

## Open items across Release 3

One list of everything above that stays OPEN. Each item is defined in its section; none is closed by this list.

| Item | Section | Status |
|---|---|---|
| AI_GRID canary tolerance for `evidence.aiCompareMismatches` (no number set; reported, gates nothing) | AI Grid (E4) | OPEN |
| AI_GRID live numbers: backlog, mismatch and conflict counts on a real tenant | AI Grid (E4) | OPEN |
| Alerts configured in the monitoring system and exercised | Directory sources (D5), section 6 | OPEN |
| Runbooks exercised by an operator | Directory sources (D5), section 6 | OPEN |
| A real Entra tenant: consent, scope, group filter, delta round trips, 410 reset, throttling | Directory sources (D5), section 6 | OPEN |
| A real Okta org: service app with private-key JWT, scopes, system log of reads, rate limits | Directory sources (D5), section 6 | OPEN |
| Incremental freshness against live Entra and Okta (95% within schedule plus 15 minutes) | Directory sources (D5), section 6 | OPEN |
| Search p95 on a deployed database (real tenant HMAC tokens, production instance size, concurrent load) | Directory sources (D5), section 6 | OPEN |
| Deployed KMS tenant-key wrapper | Directory sources (D5), section 6 | OPEN |
| Pinned-image screenshot comparison and full route sweep for the Release 3 screens | Browser journeys and accessibility | OPEN |
| Screen-reader check of the new dialogs | Release 3 scorecard, Accessibility | OPEN |
| Run the tests for STRIDE findings 3–5 (fixed in code, never executed) | STRIDE review | OPEN (verification) |
| Penetration test of the Release 3 surfaces | STRIDE review | OPEN |
| AI owner filter and AI coverage miss the §13 budgets at 250,000 artifacts; fix on `fix/ownership-ai-cached-filter`, ITs pass, benchmark not run, not merged | Release 3 service levels | OPEN (blocks the Performance gate) |
| Full gates not run on this tip: backend `mvn -Ppostgres-it verify` with JaCoCo and SpotBugs, frontend lint/typecheck/build/coverage, `e2e/run.mjs journeys` | Release 3 scorecard | OPEN |
| CVE coverage at 300,000 occurrences (3x) not run | Release 3 service levels | OPEN |
| Inventory coverage at production cache size (possible full-cache scan) | Release 3 service levels | OPEN (cleanup) |
