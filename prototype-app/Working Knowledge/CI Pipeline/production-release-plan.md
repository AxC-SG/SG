# Production release plan (CD phase 6)

**Status:** draft for owner review, 2026-11-21. Nothing in this plan is enabled or approved.
**Scope:** how ScoutGrid releases reach customers: without downtime for routine releases, with database schema changes handled online, and with recovery that keeps customer data.
**Builds on:** the closed [CD consolidation plan](cd-consolidation-plan.md) (phases 1–4, §10 hands phase 6 to this plan), [lab release tooling](../../infrastructure/lab/README.md#releases), and the [lab release record](../AWS/LAB_IMAGE_PUBLISHING_RECORD_2026-11-15.md).

## 1. Goal

1. A routine release, including one that changes the database, causes **no customer-visible downtime**.
2. A release is **one approval** in GitHub, not a sequence of laptop commands.
3. A bad release is **undone in minutes without losing data**. Restoring a snapshot is the last resort, not the plan.
4. A change that genuinely cannot be made online is **rare, announced and scheduled**.

## 2. Where we are (2026-11-21)

The lab release of `eb344716` (`20261121t164227z-eb34471`, platform V16→V31, tenant V23→V80) shows today's cost of a schema-changing release:

| Step | Time | Note |
|---|---|---|
| Stop api and worker | 16:42:34 → 16:42:55 | Sign-in offline from here |
| RDS snapshot | → 16:47:34 | 4.5 min, the largest single step |
| Migrator (15 platform + 16 tenant migrations) | → 16:49:47 | 1 min 11 s |
| Runtime rollout | → 16:55:56 | Sign-in back at about this point |
| Bake and checks | → 17:02:20 | Failed: the signed-in smoke could not start |
| Resume, checks, frontend promote, paired checks | 17:04 → 17:12:30 | Verified |

- **About 13 minutes of outage**, unavoidable with today's design.
- **About 16 minutes where users had the new backend with the old frontend.** It worked, but only by luck; nothing guarantees that compatibility.
- **The failure was the laptop.** The new Playwright version's browser was not installed locally. A release that depends on one machine's state is fragile.
- **18 merges waited 5 days** because releasing takes manual laptop work.

Why releases need downtime today:

- `TenantSchemaCompatibility` pins `REQUIRED_MINIMUM = SUPPORTED_MAXIMUM = 80`. Each binary runs on exactly one tenant schema version, so the old binary cannot keep serving while the schema moves.
- The `application.yml` settings `minimum-/maximum-compatible-schema-version` already allow a range. Only the compiled constants force one version.
- Rollback past a migration means fixing forward or restoring the snapshot, because the previous image cannot run on the new schema.

What already works and is reused: publication, `release.py`'s recorded transaction and outcomes, the environment lock, the signed-in smoke, the bake, ECS rolling deploys (`minimum_healthy_percent = 100`, `maximum_percent = 200`, circuit breaker), staged Vercel promotion, and the OIDC role pattern pinned to environment and workflow.

## 3. Principles

1. **Additive by default.** A schema change that the previous release can live with ships online. Anything else is split until it can.
2. **Never migrate down.** Recovery is the previous image on the new schema (the normal case), fixing forward, or point-in-time restore (the last resort).
3. **Releases run in GitHub Actions.** The laptop path stays as a documented fallback, not the normal path.
4. **Production is promoted, not built.** The exact backend digest and frontend build that passed the lab are what production receives.
5. **Customer data changes the defaults.** Waived browser checks, the 7-day backup window and the lab's single-AZ database are acceptable only for the lab.

## 4. Design

### 4.1 Release classes

Every candidate is classified automatically from its migrations (§4.3) and shown at approval:

| Class | What changed | How it ships | Downtime |
|---|---|---|---|
| **A. Neutral** | No migration | Rolling deploy (today's reconcile path) | None |
| **B. Expand** | Additive migrations only | Migrate online while the old version serves, then roll out | None |
| **C. Contract** | Removes something no released version uses any more | Same as B, at least one release after the expand | None |
| **D. Breaking** | Cannot be made compatible | Maintenance window: announced, snapshot, stop, migrate, start (today's path) | Scheduled |

Class D needs its own owner approval, a customer notice period (decision D5) and a written reason why the change could not be split.

### 4.2 Expand and contract

A breaking change is split across releases:

- **Rename a column:** add the new column (B), then write both and backfill in batches (A or B), then read the new one (A), then drop the old one (C).
- **Add `NOT NULL`:** add the column nullable with a default (B), then backfill (worker job), then add the constraint as `NOT VALID` and `VALIDATE` it separately (B).
- **New index:** `CREATE INDEX CONCURRENTLY` in its own non-transactional migration (the existing `.sql.conf` pattern, as in platform V22).
- **Large data changes:** a resumable, batched worker job with progress logging, never one migration statement.

Every migration session sets `lock_timeout` (proposal: 5 s) and `statement_timeout`. A migration that cannot get its lock fails and retries instead of queueing behind traffic.

### 4.3 Schema compatibility model

The binary needs to accept a range, so the old and new versions can share a database during the release:

- **Binary N+1 runs on schema N+1.** It still declares `REQUIRED_MINIMUM` as the lowest version that has what it uses.
- **Binary N keeps running after an expand to N+1.** Replace the fixed `SUPPORTED_MAXIMUM` with a **compatibility epoch**. Each migration is tagged `expand` (default), `contract` or `breaking`. A binary supports every version up to the next `contract` or `breaking` migration after its own head. Only those two kinds move the epoch.
- **Tenant schemas in waves.** Because the binary accepts a range, the migrator can upgrade a canary tenant first, then the rest. The worker's `tenant_schema_state` line already reports mixed versions.
- **Platform schema** follows the same expand/contract rules. Confirm how a running binary reacts to a newer platform history (Flyway ignores future migrations by default, but the deployed validation path has not been checked for this) and cover it in the N−1 test below.

CI gates (in the Quality workflow, so they block merge):

1. **Migration lint.** Fails `DROP`, `RENAME`, `ALTER … TYPE`, `SET NOT NULL` without `NOT VALID`, non-concurrent `CREATE INDEX` on existing tables, and missing timeouts, unless the migration is tagged `contract` or `breaking` and references the release that made it safe.
2. **N−1 compatibility test.** Migrate a database to the candidate's heads, then run the **previous released image** against it with the signed-in smoke and the restricted-role journeys. This is the test that makes class B safe. It uses the published digest, so it costs no rebuild.
3. **Tag check.** A `contract` migration must name a column, table or constraint that the previous released image no longer references (a code-search check against that release's commit).

### 4.4 Frontend and backend compatibility

Users keep an open tab with the old frontend after a release, so both directions must work:

- **Backend N+1 serves frontend N.** API changes are additive. A removed or changed endpoint follows expand and contract like a column.
- **Frontend N+1 works on backend N** for the minutes before promotion, and after a backend rollback.
- **The order stays backend, then frontend.** Recovery stays frontend first.
- **Check it:** extend the signed-in smoke to run once with the previous frontend against the new backend (the window the 2026-11-21 release exposed). The frontend should also detect a new build and offer a reload.

### 4.5 Release runner in GitHub Actions

The same flow runs for the lab and for production, with different environments and roles:

1. **Prepare (automatic, on publication).**
   - Run `release.py check`.
   - Post a summary: commit, digest, class (§4.1), migrations, frontend change, and the outcome of the N−1 test.
   - Stage the frontend.
   - Nothing live changes.
2. **Approve.** The release job waits on a protected environment with a required reviewer. The approval is pinned to the exact commit and digest. A newer candidate supersedes the waiting one.
3. **Release.**
   - Class A: the reconcile path.
   - Classes B and C: migrate online without stopping, then roll out.
   - Class D: refused here; it needs its own maintenance-window workflow and approval.
4. **Verify.** Health checks, bake, signed-in smoke and alarms, as today, plus a synthetic probe through the whole release that counts 5xx responses and failed sign-ins (the zero-downtime proof).
5. **Accept.** A second approval, or the browser checks recorded in the run (production; §4.7).

Production also requires that the **same digest and frontend build were accepted in the lab**.

Rollback is a manual workflow behind the same approval. The laptop path (`release.py` with the local Release role) stays documented as the fallback when GitHub Actions is unavailable.

**Roles.** The lab gets a second GitHub role for migrator releases (stop, snapshot, migrator, runtime), trusted only by this workflow on `main` in its environment. Production gets its own roles in its own account. Workflow files and `release.py` get a `CODEOWNERS` entry so that changing the release path needs the owner's review. The repo is public, so this matters.

### 4.6 Recovery that keeps data

| Situation | Recovery | Target time |
|---|---|---|
| Bad code after class A, B or C | Previous image on the current schema (rolling) | ≤ 15 min |
| Bad frontend | Vercel promote of the previous deployment (already recorded) | ≤ 2 min |
| Bad data written by a release | Fix forward with a data-repair migration or job | Case by case |
| Database lost or corrupted | Point-in-time restore to a new instance, then cut over | RTO and RPO per D4 |
| Class D gone wrong | Restore the pre-release snapshot | Within the window |

- Point-in-time recovery comes from RDS automated backups. The Terraform production profile already sets 14-day retention, Multi-AZ and `db.m7g.large` (the lab: 7 days, single-AZ).
- Restore is **rehearsed** on a schedule (proposal: quarterly) with timing recorded, because an untested restore is not a plan.
- The pre-release snapshot for classes B and C becomes optional (proposal: keep it while the N−1 test is new; it costs about 4.5 minutes but no downtime when services keep running).

### 4.7 Production acceptance and operations

- **Browser checks are real.** `--waive` is not available in production. The nine checks become a short scripted list (or Playwright journeys), run by the approver or automated.
- **Signed-in smoke on production** uses a dedicated synthetic tenant and platform account that are never customer-visible.
- **Alarms are on** (`operations` set, `release_alarms_enabled`). Release verification fails on a new alarm.
- **Trivy policy** for production images: proposal: fail on fixable HIGH and CRITICAL.
- **Customer communication:** release notes for anything user-visible; a status page or email for class D windows.

### 4.8 Environments and domains

- **Production** runs in a separate AWS account from Terraform `standard` with `environment = "production"`. It has its own roles, its own Cognito, and its own Vercel production target.
- **The lab becomes pre-production.** Every production candidate passes there first.
- **The domain changes.** Today scoutgrid.io points at the lab, so production needs scoutgrid.io, and the lab moves to a subdomain (proposal: `lab.scoutgrid.io`). This is a planned cutover with its own runbook (decision D2).

## 5. Phases and exit criteria

| Phase | Work | Exit criterion |
|---|---|---|
| **P1. Lab release runner** | §4.5 for the lab: prepare, approve, release (A and the current stop-and-migrate path), accept; migrator role; CODEOWNERS | A schema-changing lab release run end to end from GitHub with two approvals and no laptop |
| **P2. Online schema changes** | §4.2–4.4: compatibility epoch, migration tags, lint, N−1 test, previous-frontend smoke, synthetic probe; class B and C paths | A lab release with an expand migration and **zero 5xx and zero failed sign-ins** in the probe; an image rollback after it |
| **P3. Production environment** | §4.6–4.8: account, Terraform production, PITR, alarms, Cognito, Vercel target, synthetic tenant, domain plan | Production bootstrapped from a lab-accepted release; one restore rehearsal with times recorded |
| **P4. First production releases** | A class A release, a class B release, an image rollback, a frontend rollback | All four verified on production with real acceptance |
| **P5. Customer gate** | Runbooks, on-call contact, maintenance-window policy, release notes | Owner signs off before the first customer is onboarded |

P1 helps immediately: it removes the laptop and the 5-day wait. P2 is what removes downtime, and it is worth doing before any customer data exists, because the rules are cheapest to adopt early.

## 6. Owner decisions

| # | Decision | Proposal |
|---|---|---|
| D1 | Production in a separate AWS account | Yes |
| D2 | Domain: scoutgrid.io for production, lab on a subdomain; when to cut over | Yes, during P3 |
| D3 | Who approves production releases (one person now; two when a second engineer joins) | Owner only, revisit at hire |
| D4 | RPO and RTO for customer data | RPO ≤ 5 min (PITR), RTO ≤ 1 h |
| D5 | Class D notice period and window | 72 h notice, low-traffic window in the customer's time zone |
| D6 | Lab releases: approval-gated or automatic after the N−1 test passes | Approval-gated until P2 is proven, then automatic for class A |
| D7 | Production Trivy policy | Fail on fixable HIGH and CRITICAL |
| D8 | Keep the pre-release snapshot for classes B and C | Yes during P2, then only for class D |

## 7. Out of scope

- Multi-region and active-active.
- Blue/green databases (RDS Blue/Green Deployments). Revisit only if a class D change becomes frequent.
- Per-customer dedicated environments.
