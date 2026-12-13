# Plan: fix the 77 AI Grid rules that have no data

2 December 2026. Status: proposal. No product code changed, nothing created in AWS or Azure.

## Goal
One release with 16 rules built, 9 merged into existing rules and 52 hidden. A rule is customer-visible only if it has real data and has been proven on a real account.

**Done when**
1. No available rule lacks a scanner value, a resource type or a code handler.
2. Each released rule gives PASS, FAIL and UNKNOWN correctly on a real or recorded account.
3. One fault creates one finding.
4. Test resources are deleted.

## Facts this plan is built on
- All 77 target `AWS_AI_LINKED_RESOURCE` or `AZURE_AI_LINKED_RESOURCE`. No Java code creates them, so the engine skips the rules silently.
- `AiSecurityFieldContract` and the sanitizer allow only listed fields and types.
- `AiGridPolicyShippingStatusService` expects exactly 159 bundled rules.
- Bundled packages cannot be edited; a change needs a new version.
- The next platform migration is V35. Recheck before starting.
- Latest `main` at planning time: af4b296e.

## Rules in scope

| Rule | Data to collect | Resource type to use | Test setup |
|---|---|---|---|
| AWS-043, 046, 069 | S3 public access block, policy, ACL | S3 data store | Create in AWS |
| AWS-063 | Gateway login type and policy mode | AgentCore gateway | Create in AWS |
| AWS-065 | Network isolation | SageMaker model (not collected as its own type today) | Create in AWS |
| AWS-067 | Root access | SageMaker notebook | Create in AWS |
| AZR-040 | Login type of Search data source | Search data source | Check the existing Search service |
| AZR-048, 049, 052 | Public blob, shared key, network | Storage account | Existing accounts, plus new fail cases |
| AWS-040, 041 | Cross-account reach, pass-role | IAM role | Create in AWS |
| AWS-048 | Vector store network access | New vector store type | Create in AWS; price first |
| AWS-070 | Macie result plus effective access | S3 data store | Macie may cost money; a recorded test may be enough |
| AZR-035, 036 | Can grant access; wildcard custom role | Role assignment (definitions are not read today) | No custom roles exist, so create one |

**Merge (9):** AWS-071 into 031, AWS-072 into 032, AZR-067 into 027/028, AZR-070 into 001, AZR-071 into 002, AZR-072 into 019, AZR-073 into 030, AZR-074 into 031, AZR-075 into 032.
**Hide (52):** the rest, including AWS-039 and AZR-033, which need a customer-approved list first.

## Design decisions
1. **Use existing resource types.** Drop the two generic types. Add a new type only for vector stores and SageMaker models.
2. **Missing permission means UNKNOWN**, never PASS or a skip.
3. **Split facts from judgment.** Scanners store plain facts; rules decide.
4. **Keep permission checks narrow.** AWS-040/041 and AZR-035/036 report "possible" unless boundaries, deny rules and organization limits were read. In an organization's management account, SCPs do not apply.
5. **New versions, same IDs**, pinned through the existing rollout controls. No approval shortcut (`devTestApproval`).
6. **Own feature branch and worktree** from latest `main`.

## Work

### Step 1: Stop the harm (PR 1)
- Migration V35: mark the 77 and XSP-007 to 012 unavailable. Check the distribution trigger and existing tenant choices first.
- New test: every available rule has a scanner value, a created resource type and a handler.
- Update catalog tests and the shipping count.
- **Gate:** the test fails on the old catalog and passes on the new one.

### Step 2: Shared parts (PR 2)
- Add reviewed fields and types to the field contract and sanitizer.
- Add permissions to the AWS and Azure permission lists and onboarding text.
- Make a matching rule with no subjects visible as "not assessed".
- Test kit: pass, fail, missing, stale, denied.

### Step 3: Build in parallel
- **PR 3 AWS settings:** 043, 046, 063, 065, 067, 069.
- **PR 4 Azure settings:** AZR-040, 048, 049, 052.
- **PR 5 Permissions and data:** AWS-040, 041, 048, 070; AZR-035, 036.
- **PR 6 Merges:** the 9, plus AWS-031 (AUTHENTICATE_ONLY), AWS-013, AWS-023 and AZR-018 fixes.
- Each rule gets its own severity reason and fix steps.

### Step 4: Prove on real accounts
- Azure: read existing resources first, then create only missing cases.
- AWS: fake data only, tagged `aigrid-test`, deleted after each run.
- Scanner uses a separate read-only role, never the admin login.
- Two people label results independently. Use the repo's precision gate.
- A small test account cannot prove field accuracy. Call the result "lab proven".

### Step 5: Release
- Publish passing rules together in one release; failures stay hidden.
- Rollback: pause the rule. Code stays.

## Size (rough guess)
| Step | One developer | Two developers |
|---|---|---|
| 1 | 2-3 days | 2-3 days |
| 2 | 1 week | 4-5 days |
| 3 | 4-5 weeks | 2.5-3 weeks |
| 4 and 5 | 1.5-2 weeks | 1.5 weeks |
| **Total** | **About 7-9 weeks** | **About 5-6 weeks** |

Step 4 can start while Step 3 is running.

## Risks
| Risk | Plan |
|---|---|
| The AWS login controls the organization | Create a separate test account; otherwise get explicit sign-off |
| Organization rules limit new accounts | Listed SCP names include spend-limit denies for Bedrock, SageMaker and Lambda, plus a region restriction; check what they do and where they attach |
| No AWS budget found in that account | Set a spending alert before creating anything |
| Azure sign-in is Owner | Scanner gets its own Reader role; changes need approval |
| Public test storage | Fake data, short life, automatic cleanup |
| Permission rules are hard | If they slip, release the rest |
| Two reviewers needed | Name them before Step 4 |
| Lab is parked | Run locally first; un-park only for the final check |

## Decisions for the owner
1. AWS test account: new separate account (recommended) or management account?
2. AWS spending limit and region.
3. Permission to create and delete tagged test items in Azure.
4. Start Step 1?

# Update 2 (2 December 2026): replaces anything above that conflicts

**Owner decisions:** separate AWS test account; spend under $20; Azure test items may be created and deleted; all code tested locally; one PR at the end.

## Corrections found by tracing the collectors
1. **79 settings rules are dead, not 77.** AWS-023 (enabled) and AWS-024 (required) target `AWS_S3_DATA_STORE`; the scanner creates `AWS_S3_BUCKET`. AZR-032 also lists `AZURE_ONELAKE_STORES`, which the Azure code does not name; its Storage half still works.
2. **AgentCore roles are found, but their permissions are not read.** `collectIam` covers Classic agent roles only; `collectAgentCoreUtilities` stores just the role ARN.
3. **IAM data may be lost with several regions.** `discover` keeps only the first IAM_GLOBAL scope per run, and that scope holds the first region's agent roles.
4. **Public S3 check is too simple.** `isBucketPublic` reads only the bucket policy status; a missing policy counts as not public.
5. Distribution changes pass through `require_ai_grid_distribution_approval`. To withdraw: available=false, stage PAUSED, pinned_version null.

## Classic versus AgentCore
AWS restricts CreateAgent and InvokeInlineAgent per account to those with recent use, with no exceptions, so the new account cannot create Classic agents. Knowledge Bases and Guardrails are unaffected. Classic has no announced end date.

| Rules | Effect |
|---|---|
| AWS-063, 071, 072 | Already AgentCore. Keep |
| AWS-043, 046, 069, 070, 048 | Knowledge Base data. Keep; also link through AgentCore gateway where possible |
| AWS-065, 067 | SageMaker. Not affected |
| AWS-040, 041 | Would be wasted on Classic roles. Build for AgentCore and SageMaker roles |
| AWS-001, 003, 004, 005 and the Classic graph | Keep as is, add nothing (005 can also read AgentCore roles once permissions are collected) |

## How other review items affect this work
| Item | Decision |
|---|---|
| P0-2 duplicate rules | Include: the merges touch the same rules |
| P0-3 misleading rules | Include, plus AWS-023 and 024 |
| P0-4 October fixes and approval bypass | Prerequisite: run regressions first and close the bypass |
| P0-5 severity and fix text | Include for touched rules only |
| P1-7 AgentCore pack | Split: take gateway login, policy mode and role permissions now; the rest later |
| P1-8 accuracy | Limited to the released rules, called "lab proven" |
| P1-9 attack paths | Later, but store facts they can reuse |
| P1-11 coverage states | Include only "no matching resource" |
| P1-6, P1-10, P2 | Independent. Later |

## Prerequisites in order
1. New worktree from latest main; JDK 17 (installed); local PostgreSQL (accepting connections); start Docker only if a test needs it. Baseline test run.
2. Run October regressions.
3. Fix AgentCore permissions, the multi-region IAM loss and resource type names.
4. Build-check test. 5. Build and merge rules. 6. Live test. 7. One PR.

## AWS test account
- Needs a unique root email address. Region: ap-southeast-2 (the organization policy allows it; most services are denied elsewhere).
- Budget alerts at $5, $10 and $15, and a budget action at $18 if supported. Budget data lags, so this is not a hard cap.
- No endpoints, no OpenSearch, no Macie. Use recorded responses for AWS-048 and AWS-070; they stay hidden until proven on a real resource.
- Notebook only for minutes. Delete tagged items after each run.

## One PR
Build in local commits per step, each with passing tests, so one PR stays reviewable and revertible. V35 must be renumbered if main takes it first.
Release remains 14 live-provable new rules (AWS-048 and 070 wait), 9 merges.
