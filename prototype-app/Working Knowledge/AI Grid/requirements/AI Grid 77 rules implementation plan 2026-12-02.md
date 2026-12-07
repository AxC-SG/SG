# Plan: make the AI Grid rules trustworthy

2 December 2026, update 5 (3 December). Status: PR 1 is merged as #168. PR 2 code is written and saved locally; it is not pushed.

**PR 2 status**

| Step | Status |
|---|---|
| 4. Scanners | Done for AWS and Azure |
| 5. Rules | Done, with the changes below |
| 6. Prove on real accounts | Skipped by the owner on 3 December. The Azure scanner was tried live first; AWS was not. No rule is "lab proven" |
| 7. Release | Not started: needs the PR merged and deployed. All new versions are preview only |

**Changes from the plan**
- 43 new rule versions: 22 AWS and 21 Azure.
- 14 faulty live Azure rules and 10 faulty AWS rules are hidden when PR 2 is deployed. Seven of those Azure rules were fixed although they were not in this plan.
- AZR-032 was not rebuilt. Purview cannot tell "not checked" from "checked and clean".
- AZR-040 is mostly UNKNOWN because Azure hides how a data source logs in.
- All 13 older rules stay on. None matches its replacement fully; the reasons are in `legacy-policy-parity.json`.
- 11 health checks moved. AWS-010 and AWS-027 stay as findings because they can be real risks.
- The scan-permission check for Azure roles and bots looks in the wrong region. It was left alone because fixing it would turn on faulty rules; they are hidden now, so it can be fixed later.
- The test-account section below was not used.

This is now the only version to follow. The earlier text is kept in `Archive/plans/`. It comes from `reviews/AI Grid policy and market review 2026-12-02.md`.

## 1. Goal

Customers should see a rule only if it has real data and has been proven on an account.

**The 77 rules with no data become:**

| Result | Count |
|---|---|
| Built and proven live | 12 |
| Built, but hidden until proven live (AWS-048) | 1 |
| Merged into rules we already have | 12 |
| Hidden | 52 |
| **Total** | **77** |

"Proven live" means lab proven and in preview, not released to customers.

**Done when**
1. Every available rule has a scanner value, a resource type the scanner creates, and a code handler.
2. Each preview rule gives the right answer for pass, fail, missing, stale and no-permission cases. Missing, stale and no-permission data never become PASS.
3. One problem creates one finding.
4. A test note alone can't approve a rule for customers.
5. Test resources are deleted.

## 2. Which review items this fixes

| Review item | After this plan |
|---|---|
| P0-1 Hide dead rules | **Done** |
| P0-2 Turn off 13 older duplicates | **Done**, for each one that passes the match check in step 5 |
| P0-3 Fix misleading rules | **Built, in preview.** Customers get it after the accuracy check |
| P0-4 October fixes and approval bypass | **Done** |
| P0-5 Severity, fix text, health checks | **Part**: health checks moved; severity and fix text only for rules we touch |
| P1-7 AgentCore | **Part**: gateway login, policy mode, role permissions |
| P1-8 Accuracy | **Part**: preview rules only, called "lab proven" |
| P1-9 Attack paths | **Part**: reusable facts only |
| P1-11 Coverage states | **Part**: "no matching resource" only |
| P1-6, P1-10, all of P2 | **No** |

## 3. Decisions

**Already made by the owner**
- Use a separate AWS test account and spend under $20.
- Azure test items may be created and deleted.
- Test all code locally.
- Two PRs. PR 1 holds steps 1-3. PR 2 holds the rest.
- New and changed rules are preview only until they pass the accuracy check.
- Start with AWS, then Azure.
- One bad bucket creates one finding, listing every agent that uses it.

**Reviewers: not needed for this plan.** The accuracy check asks people to say whether each finding is real. HIGH and CRITICAL rules need two different people; others need one. Preview skips that check. Name reviewers before any rule moves from preview to customers. The approver must also be someone other than the rule's author.

**What "preview" means here**
- It uses the existing dev/test deployment (stage `DEV`), for named test tenants.
- The tenant setting must be PREVIEW so that no findings are created.
- Each rule has only one live version. Moving a live rule to `DEV` hides it from every tenant not on the list.
- So list every current test tenant, and never do this to a live rule in an environment with a real customer.
- The code accepts any active tenant, so check the list by hand or add a guard.

**Found while building PR 1**
- PR 1 hides **89** rules: the 77, XSP-007 to 012, AWS-023 and 024, AZR-027 and 028, and two older preview rules (`AZURE_SEARCH_DATA_SOURCE_NON_IDENTITY_AUTH`, `SENSITIVE_AI_DATA_SOURCE_WITH_PUBLIC_CONTENT_ACCESS`).
- AZR-027 and 028 look for `AZURE_BOT_SERVICE`; the scanner creates `AZURE_BOT_SERVICES`. Fix both in PR 2. Keep `AZURE_BOT_PASSWORD_AUTH_WITHOUT_MANAGED_IDENTITY` on until AZR-027 works.
- None of the 181 built-in approvals links to an answer-key run or accuracy review. They were not revoked.
- **Preview blocker for PR 2:** `singleCurrentVersion` refuses a rule with two active versions. Choose a safe way to preview a new version beside the live one before step 5.
- A platform owner can still restore a hidden rule by hand with its old approval.

## 4. Rules in scope

### Build (13)

| Rule | What it checks | Test |
|---|---|---|
| AWS-040, 041 | Roles that reach other accounts or pass on powerful roles. AgentCore and SageMaker only | AWS |
| AWS-043 | S3 public-access block is incomplete | AWS |
| AWS-046 | S3 is open to unapproved accounts | AWS |
| AWS-048 | Vector store is open to the network | Recorded only; stays hidden |
| AWS-065 | SageMaker model has network isolation off | AWS |
| AWS-067 | SageMaker notebook has root access on | AWS |
| AZR-035, 036 | Roles that can grant access; overly broad custom roles | Azure; create a custom role |
| AZR-040 | Search data source logs in with a key or secret | Azure |
| AZR-048, 049, 052 | Storage: public blobs, shared keys, open network | Azure |

AWS-046 needs a customer-approved account list. Without one, its result is UNKNOWN.

### Merge (12)

| Merge this | Into | Reason |
|---|---|---|
| **AWS-069** (new) | AWS-017 | The rule generator lists it as 017's replacement |
| **AWS-070** (new) | AWS-024 | The rule generator lists it as 024's replacement |
| **AWS-063** (new) | AWS-031 | Both check gateway login |
| AWS-071 | AWS-031 | Same |
| AWS-072 | AWS-032 | Same |
| AZR-067 | AZR-027 and 028 | Same |
| AZR-070, 071 | AZR-001, 002 | Same |
| AZR-072 | AZR-019 | Same |
| AZR-073, 074, 075 | AZR-030, 031, 032 | Same |

### Who reports an S3 problem

| Problem | Only this rule reports it |
|---|---|
| Bucket is truly public | AWS-017, moved from the knowledge base to the bucket |
| Bucket is public **and** holds confirmed sensitive data | AWS-024; AWS-017 stays quiet |
| Bucket is not public, but its safety block is incomplete | AWS-043 |
| Bucket is open to an unapproved account | AWS-046 |

Moving AWS-017 changes which object its findings sit on. Carry the history over or close old findings with a clear reason.

### Hide (52)
The rest, including AWS-039 and AZR-033. They need a customer-approved list first.

### Older rules to retire (13)
These are on today, and so is their replacement:

| Older rule | Replacement |
|---|---|
| AWS_BEDROCK_WEAK_GUARDRAIL | AWS-002 |
| AWS_BEDROCK_GUARDRAIL_NOT_ATTACHED | AWS-001 |
| AWS_BEDROCK_INVOCATION_LOGGING_DISABLED | AWS-009 |
| AWS_BEDROCK_PUBLIC_KB_S3 | AWS-017 |
| AWS_BEDROCK_UNAUTH_LAMBDA_URL | AWS-006 |
| AWS_BEDROCK_WILDCARD_AGENT_ROLE | AWS-005 |
| AZURE_AI_DIAGNOSTIC_LOGGING_DISABLED | AZR-005 |
| AZURE_AI_LOCAL_AUTH_ENABLED | AZR-003 |
| AZURE_AI_UNRESTRICTED_PUBLIC_ACCESS | AZR-001 |
| AZURE_BOT_PASSWORD_AUTH_WITHOUT_MANAGED_IDENTITY | AZR-027 |
| AZURE_ML_ENDPOINT_LOCAL_AUTH_ENABLED | AZR-022 |
| AZURE_RAI_POLICY_NON_BLOCKING_FILTER | AZR-010 |
| AZURE_SEARCH_LOCAL_ADMIN_AUTH_ENABLED | AZR-026 |

Keep `AZURE_AI_CUSTOMER_MANAGED_KEY_MISSING`: its replacement, AZR-004, is off.

**Three preview rules also overlap this work.** Don't turn both sides on:
- `AZURE_SEARCH_DATA_SOURCE_NON_IDENTITY_AUTH` with AZR-040
- `MCP_PUBLIC_ENDPOINT_WITHOUT_CONFIGURED_AUTH` with AWS-063 (now AWS-031) and AZR-066
- `SENSITIVE_AI_DATA_SOURCE_WITH_PUBLIC_CONTENT_ACCESS` with AWS-024 and AZR-048

### Health checks to move (13, from rule names)
AWS-003, 010, 018, 019, 027, 029, 030, 033, 036, 038; AZR-007, 023, 025.

Check each one first. AWS-010 (guardrail not active) and AWS-027 (model no longer supported) may be real risks and could stay.

## 5. Facts behind the plan

- The 77 rules point to `AWS_AI_LINKED_RESOURCE` or `AZURE_AI_LINKED_RESOURCE`. The scanners never create these.
- AWS-023 and AWS-024 point to `AWS_S3_DATA_STORE`; the scanner creates `AWS_S3_BUCKET`. The bucket is recorded under two artifact types, so check that one bucket isn't judged twice.
- AZR-032's storage half works; nothing in the AI Grid code names its OneLake type.
- **Reversed rules.** A rule fails when its condition is true. AWS-065 is "isolation enabled = true", so it fails safe models. Many of the 77 have this pattern. In this plan's scope, AZR-052, 067, 071 and 074 are reversed or unclear, and so are several other merged rules.
- The approval bypass is in `AiGridValidationGovernanceService.java:524`.
- October fixes were committed on 13 October with tests. They haven't been rerun for this plan.
- `collectIam` reads Classic agent roles only. AgentCore roles are found, but their permissions are not read.
- With several regions, only the first region's IAM data is kept.
- The public S3 check reads only the bucket policy status. No policy counts as not public.
- SageMaker models are not listed. One denied SageMaker call can block the rest.
- `AiGridPolicyShippingStatusService` expects exactly 159 bundled rules.
- Bundled packages can't be edited. A change needs a new version.
- The match file, `policy-packages/legacy-policy-parity.json`, marks older-rule matches as unverified by default.
- To hide a rule: available = false, stage = PAUSED, pinned version = null.
- The next platform migration is V35. Recheck before starting.

## 6. Design rules

1. Use resource types we already have. Add only vector store and SageMaker model.
2. Missing permission means UNKNOWN.
3. Scanners store facts; rules judge them.
4. **Write down what true and false mean for every rule before coding it.** Test both.
5. Say access is "possible" unless every limit on it was read.
6. Keep rule IDs and add new versions. Don't use the approval bypass.
7. Add nothing to Bedrock Classic rules. New accounts can't create those agents.
8. Work in a new worktree from latest `main`.

## 7. Steps

### Step 1. Check the starting point
- Run the current tests and the October regression tests. Fix only what fails.
- **Pass when:** October tests are green, or every failure has a fix and a test.

### Step 2. Close the approval bypass
- A test note alone can no longer approve a customer release. Dev and test deployment still works.
- Keep demo auto-publish off in deployed setups.
- List existing approvals that have no accuracy evidence. Don't revoke them automatically; the owner decides.
- **Pass when:** a test proves the bypass is refused.

### Step 3. Hide the dead rules
- Migration V35 hides the 77 rules and XSP-007 to 012. Check tenant choices first.
- Update the 159 count and catalog tests if they change.
- Add a CI check that every available rule has a value, a resource type and a handler.
- AWS-023, AWS-024, AZR-027, AZR-028 and two older preview rules also fail this check. Hide them too. Step 5 fixes the first four.
- **Pass when:** the check fails on the old catalog and passes on the new one.
- **PR 1 ends here.**

### Step 4. Fix the scanners
Do AWS first, then Azure. The same order applies to steps 5 and 6.
- Read AgentCore and SageMaker role permissions.
- Keep IAM data from every region.
- List SageMaker models. Give each SageMaker family its own error handling.
- Read S3 public-access block, policy and ACL, plus the account-level block.
- Read gateway login type and policy mode.
- Read the Azure settings needed for section 4, including role definitions.
- Update permission lists, setup text, field contract and sanitizer.
- **Pass when:** pass, fail, missing, stale and denied tests work for each new fact.

### Step 5. Build, merge and clean up
- Build the 13 rules.
- Do the 12 merges.
- Decide how to preview a new version beside the live one.
- Fix AWS-013, 023, 024, 031 and AZR-018, 027, 028. **Fix AWS-023 and 024 together with the S3 merge**; fixing the name alone switches them on and can duplicate findings.
- Retire each of the 13 older rules only after its replacement matches on rule logic, data, settings and finding history. If it doesn't match, keep it and record why.
- Move the health checks to a health view. Close their open findings with a reason and keep the history.
- Show "no matching resource" as `NOT_ASSESSED`.
- Give every touched rule its own severity reason and fix steps.
- **Pass when:** one planted fault gives one finding, and old history is still there.

### Step 6. Prove it on real accounts
- Use fake data tagged `aigrid-test`. Delete it after each run.
- Scan with a read-only role, never the admin login.
- **Pass when:** the five cases work for each rule. Call this "lab proven". Pass, fail and denied use real accounts; missing and stale may use recordings.

### Step 7. Release
- Put new and changed rules in preview, as defined in section 3.
- A rule leaves preview only after the accuracy check.
- For a rule that is live today, keep the current version in any environment with a real customer.
- AWS-023 and AWS-024 stay hidden from customers until they pass, because their current versions don't work.
- In those environments, keep an older rule on until its replacement is live and matches.
- AWS-048 stays hidden.
- To undo: pause the rule. Code stays.

## 8. Boundaries with later work

| Later item | Here | Later |
|---|---|---|
| AG-03 discovery | Collect SageMaker models | Measure coverage |
| AG-04 coverage states | `NOT_ASSESSED` for no resource | All other states |
| AG-05 proven rules | Supply candidates | Pick and prove 5-8 |
| AG-13 shared causes | One finding per bucket | Rank fixes |
| AG-25 deeper checks | S3, storage and role facts above; mark as done | Everything else |
| AG-29 permissions | "Possible" access | Full permission analysis |
| P1-7 AgentCore | Gateway and role checks | Code interpreter, token passing |
| P1-9 attack paths | Reusable facts | Paths, including XSP-001 to 006 |
| P0-5 | Touched rules | Severity and fix text for other rules |

AG-03 says to start with one cloud. This plan starts with AWS.

## 9. AWS test account
- Needs its own root email. Region: ap-southeast-2.
- Alerts at $5, $10 and $15, plus a budget action at $18 if supported. Cost data arrives late, so this isn't a hard cap.
- No endpoints, OpenSearch or Macie. Use recordings for AWS-048 and the sensitive-data part of AWS-024.
- AWS-024 can't be called proven live until a real Macie result is used.
- Run a notebook for minutes only.

## 10. Time (rough guess)

| Steps | One developer | Two developers |
|---|---|---|
| 1-3 | 1-1.5 weeks | 1 week |
| 4 | 2-2.5 weeks | 1.5 weeks |
| 5 | 4-5 weeks | 2.5-3 weeks |
| 6-7 | 1.5-2 weeks | 1.5 weeks |
| **Total** | **About 9-11 weeks** | **About 6.5-7 weeks** |

Longer than before because of the older rules, health checks and bypass. Collecting 73 samples per rule is not included.

## 11. Risks

| Risk | Plan |
|---|---|
| Older rules don't match their replacements | Keep them and record why |
| Closing the bypass blocks releases | Expected: preview only until the accuracy check passes |
| Preview hides a live rule from other tenants | List every test tenant; not allowed where there are customers |
| Test account is inside the organization | Check organization limits first |
| Azure login is Owner | Give the scanner its own Reader role |
| Public test storage | Fake data, short life, automatic cleanup |
| Permission rules run late | Release the rest |
| Lab is parked | Work locally; un-park only for the final check |
| `main` takes V35 first | Renumber |
