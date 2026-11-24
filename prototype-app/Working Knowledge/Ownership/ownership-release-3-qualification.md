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

**Fake-provider run.** `DirectoryScaleBenchmarkPostgresIntegrationTest` is skipped unless `-Ddirectory.perf=true`:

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
