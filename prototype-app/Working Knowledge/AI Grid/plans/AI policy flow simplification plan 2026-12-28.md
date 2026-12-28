> **Status:** approved December 28, 2026 and implemented as one change. Shipped migrations are platform V57 and tenant V118 (the plan text says V54/V115). The lab is the only environment.

# AI policy flow simplification plan (December 28, 2026)

Status: proposal. Nothing has been built. Written against `origin/main` 73d9d9aa (platform V53, tenant V114).

## Environments

The Sydney lab is the only environment (owner, December 28). There is no dev environment and no production yet, and no customers.

| Stage | Policy testing happens in | Tenants get |
|---|---|---|
| Now | CI, then the lab | Lab tenants: draft and released versions |
| Once production exists | CI, then the lab (or a dev environment, if created) | Production tenants: released versions only |

One setting, `app.ai-grid.catalog.include-drafts`, makes the difference: on in the lab, off by default. It does not depend on the environment name, because the lab already runs with deployed-environment safety checks. A future production needs no code change.

## Target flow

1. **Define and test.** A policy is a versioned JSON package in git. The lab, as the test environment for now, runs draft and released versions.
2. **Ship.** Deploying is the rollout, and a policy is on for every tenant by default. `released` marks a version as tested and allowed into production once that exists.
3. **Validate.** Each tenant notices the new version and re-checks its latest scan. No one starts it.
4. **Findings.** FAIL opens or updates a finding, PASS resolves it, missing evidence does neither.
5. **Tenant switch.** A tenant admin can turn any policy off. Its findings become Deferred. Turning it on brings them back and re-checks them.

Versions stay: every version is kept and immutable, one is live, and each finding records the version that judged it.

## What is wrong today

| Area | Today | Effect |
|---|---|---|
| Path to production | Import, answer key, two-person precision review, approve, dev deploy, canary, publish all; plus Phase 1 preview, release board, and R1/R2 certification | None of the 41 live rules went through it. All 41 were approved by migrations with no answer-key run, so release status is always "blocked" |
| Shipping a rule | JSON package **and** a hand-written SQL migration with the same content | Two copies to keep equal |
| Several versions | Approve (without a version), dev deploy and publish return 409 if a rule has more than one current version | The 13 rules with 2.x previews cannot be published through the product |
| Publish to all | Fails if any active tenant has neither a scan nor a dev deployment | One new tenant blocks everyone |
| New tenants | A published rule is visible only to tenants listed in its release binding | Tenants created after a publish never get the rule. Not visible yet only because no bindings exist |
| Defaults | REQUIRED, ENABLED, PREVIEW, DISABLED | Of 41 live rules only 28 raise findings (18 REQUIRED, 10 ENABLED); 10 are DISABLED and 3 PREVIEW. Tenants cannot turn off the 18 |
| Turning off | Findings are auto-closed as not affected | Not the wanted behaviour, and it hides an unfixed problem |
| Attack-path rules (AGCF-XSP-001 to 006) | The switch saves but does nothing: exposure code never reads it, and exposure findings store the correlation ID instead of the policy ID | Turning them off leaves findings open and creates new ones |

## Design

### 1. Git is the only place a policy is defined

- Each package gets `status`: `draft`, `released` or `retired`. This replaces `lifecycle`, `releaseStatus` and `defaultSelection`.
- The build bundles the packages into the backend. A new `AiGridCatalogSync` loads them into `platform.ai_grid_policy_versions` when a worker starts, under an advisory lock.
- With `include-drafts` on (the lab, and local runs), draft and released versions load and the newest is live. With it off, only released versions load. This replaces dev deploy, canary and rule preview.
- In the lab a draft behaves exactly like a released policy: on for all lab tenants, with real findings. That tests the real flow. A policy that is not ready to test is paused (section 4).
- The highest loaded version is live. The database already allows only one PUBLISHED version per policy; keep that index and the trigger that makes released packages immutable.
- A version is fixed once it has been deployed, draft or not; changing a draft after that means a new version number. A changed file under a deployed version number fails the build, and fails the sync without changing the live catalog.
- No migration is needed for a new rule unless it adds a new fact, capability or control objective. Those stay as migrations.

### 2. Rollout is a comparison, not a workflow

`ai_grid_policy_selections` already has `platform_policy_version` per tenant and policy. A worker job compares it with the live version for each active, entitled tenant. In one transaction it records the new version and queues one assessment for all changed policies.

- Uses the existing durable assessment queue (`AiGridAssessmentWorker`), with its leases and retries.
- New tenants, missed runs and restarts need no special handling: a difference is found and fixed.
- A tenant with no scan has nothing to check; its first scan runs every policy.
- Evidence older than a rule allows (usually 24 hours) gives "unknown", not a finding. The worker already requests a new scan in that case, so some findings appear after that scan rather than immediately.
- Replaces release bindings, rollouts, rollout tasks and lazy default seeding on page reads.

### 3. Tenant switch: on or off

- API: `PUT /api/ai-policies/{id}/enabled` with `{enabled, reason}`, `TENANT_ADMIN` or `PLATFORM_OWNER` as today. REQUIRED and PREVIEW go away; "enable all" stays.
- Existing choices: a tenant's own DISABLED stays off; everything else becomes on.
- Scope, exceptions and parameters (approved lists) are unchanged.

**Off**, in one transaction under the tenant assessment lock:
- OPEN findings of the policy become SUPPRESSED with type DEFERRED, no end date, reason "Policy turned off by <admin>". This is the app's existing Deferred state, so lists, filters, campaigns and ticket sync already understand it.
- Findings a person already deferred, accepted or marked false positive are not touched.
- The policy is no longer evaluated for that tenant.

**On**:
- Only findings deferred by the switch reopen, with a new remediation clock.
- A re-check is queued: fixed resources resolve, failing ones stay open.

Details the build must get right:
- **Marker.** Tenant V115 adds `findings.suppression_source`. Without it, turning a policy on would also reopen findings a person deferred.
- **Skip, don't downgrade.** `AiGridFindingService.closeForPolicyDowngrade` closes any finding of a disabled policy, including deferred ones. Off policies must be skipped before evaluation. Resources outside a policy's scope use the same path with a fake DISABLED value; they must keep closing, through `closeOutsideScope`.
- **Expiry.** If a person's deferral expires while the policy is off, the 15-minute job must turn it into a policy deferral instead of reopening it.
- **Approval rule.** A tenant can require approved requests for exceptions, which would reject this with 409. Add a `POLICY_DISABLED` source that is exempt; the admin's switch is the decision, and it is audited.
- **Removed resources.** Findings whose resource disappeared while the policy was off must close, not stay open, when it is turned on.
- **Attack paths.** Map XSP policies to their correlation, skip correlations that are off, and defer their findings by correlation ID.

### 4. Platform controls: two

| Control | Effect |
|---|---|
| Pause for all tenants | Stops a noisy rule, and holds back one that is not ready to test. Same deferral as the tenant switch; resume restores it |
| Retire (`status: retired`, shipped) | Rule removed. Findings auto-close as deprecated, as today |

To go back to older logic, release it under a new version number. Pause covers the time until then.

### 5. The test gate moves to CI

The approval gate is replaced by a build rule: **a version cannot be `released` without tests that run the real evaluator for FAIL, PASS and missing evidence.**

- `AiGridProvenRulesPostgresIntegrationTest` and `AiGridAzureProvenRulesPostgresIntegrationTest` already work this way; extend them to every released rule.
- The current 414-case answer key does not count. Its cases are labels ("asserted by platform run"), not inputs.
- `AiGridRuleIntegrityPostgresIntegrationTest` stays: a rule needs a collector, a fact and a handler.
- The live test bed plan (December 27) becomes the check on real cloud resources before a version is marked `released`. It was written for a local backend; it now runs through a lab test tenant instead, so the lab must be up during a run. Its precision-gate and second-reviewer questions are no longer needed.

What is given up: independent approval and a measured false-positive rate. That is acceptable with no customers. Before the first one, decide whether HIGH and CRITICAL rules need a second reviewer on the PR.

## Work, in order

Four PRs, each usable alone. Branch from `main`, not from the current e2e branch.

### PR 1: tenant switch and deferral
- Tenant V115: `suppression_source`; selections reduced to on/off.
- Off/on behaviour above, including attack paths and the expiry job. Remove the second close in `AiSecurityApiService.updatePolicy`.
- Policies list and detail pages: on/off, and a confirmation showing how many findings will be deferred. Finding detail: "Deferred because the policy is turned off".
- Tests: off, on, fixed while off, removed while off, person-deferred untouched, expiry while off, approval-required tenant, scope exclusion still closes, attack path, off during a running assessment, other tenant unaffected.

### PR 2: catalog from git and automatic rollout
- `include-drafts` set on in the lab runtime configuration (`infrastructure/`, needs approval).
- Package `status`, bundling, `AiGridCatalogSync`, build checks, and the version comparison job.
- Platform V54: replace the approval triggers and reduce distribution to a paused flag. `AiGridPolicyResolution` becomes "the PUBLISHED version, not paused".
- Pause and resume.
- Tests: fresh database, upgrade from V53, unchanged restart does nothing, changed released file rejected, draft never loaded with `include-drafts` off, two workers at once, new tenant, tenant without a scan, new version updates the same finding.

### PR 3: remove the old process
- Delete Phase 1 preview, release board, R1/R2 certification, validation governance, rollout, rule preview, demo auto-publish and shipping status, with their controllers. About 3,800 lines of backend code, plus tests and UI.
- Move what is still used: digest helpers, and the deprecation close path for Retire.
- Platform policy pages become a catalog: live version, version history, release notes, tenants on/off/pending, Pause.
- Platform V55 and tenant V116 drop the unused tables, last, so PR 2 can be rolled back without data loss.
- Rewrite the policy sections in `docs/`, the `CLAUDE.md` files and `policy-packages/`.

### PR 4 onwards: rules
- The 28 rules that raise findings today stay on in the lab from PR 2. Those with a newer 2.x draft move to it there. Each is marked `released` once it passes the test gate.
- The other 13 live rules and the 28 paused ones load as `draft` and **paused**. Resume them in the lab in small groups to test, then mark them `released`.
- Rules that need an approved list (for example AGCF-AGT-004, AGCF-MDL-001, AGCF-MCP-002) must report "needs setup" until the tenant sets one. The live 1.0.0 of AGCF-AGT-004 approves a single model, so shipping it on by default would flag almost every agent.
- 26 live rules still have placeholder "why it matters" text. Fix it in their next version.

## Risks

| Risk | Handling |
|---|---|
| A bad rule reaches every tenant at once | Now: lab tenants only, and Pause for all. In production: the CI gate and a lab run come first |
| Draft findings appear in lab demo tenants | Not-ready rules stay paused; test in small groups; turn a rule off in a demo tenant if needed |
| Many findings on release day | Expected only from PR 4. Release rules in small groups; one queued assessment per tenant |
| A tenant turns off a serious rule | Allowed by design. Audited with a reason; findings stay visible as Deferred |
| Startup sync fails | Previous catalog stays live and the worker reports it; the API keeps serving |

Verification after each release: every active tenant's recorded version equals the live version, no failed assessments, and one off/on round trip on a test tenant.

## Owner decisions

Settled: the lab is the only environment for now (see Environments).

1. **The 13 live rules that raise no findings today: hold as paused drafts until tested?** Recommended: yes. The alternative is turning them on now, which would create noise from default lists nobody chose.
2. **Approve editing `scripts/` and the lab runtime configuration, and deleting the certification tables.** Both locations are on the never-touch list (the policy compile script, one smoke test and one lab setting change), and the tables hold no approvals worth keeping.

## Out of scope

New rules, new collectors, runtime policies, the CBOM rule rollout, and per-tenant custom policies.
