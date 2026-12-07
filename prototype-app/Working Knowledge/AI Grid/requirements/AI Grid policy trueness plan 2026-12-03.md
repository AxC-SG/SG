# Plan: make AI Grid policies true

3 December 2026, update 2. Checked against `main` at `f63a7cb9` by reading code. Nothing was run.

## Goal

Every rule in this plan checks what its name says and gives the right answer.

## Owner decisions

- No active customers and no customer data. Treat this as a fresh implementation and take the quickest route.
- Do not touch attack paths (XSP rules) or severities.
- Real-account tests and accuracy reviews happen once, at the end.

## The quick route

1. Correct the live rules **in place** (version 1.0.0), with no preview copy. Migration V39 did this already: it rewrites the stored rule and its digest together.
2. No moving of tenant settings, no linking of old findings, no history work.
3. Where the fault is in the scanner, fix the scanner.
4. Still add a new migration file (next is platform V40). Applied migrations are never edited; CI checks this.
5. Severity values stay exactly as they are.

**What this costs.** Approvals get attached to rules whose logic changed, so they no longer show that anyone approved the new logic. The sampled approvals had no accuracy evidence anyway. **Redo these approvals before the first customer.** The list of changed rules goes in the PR.

## Part 1: right answers

| Rule | Change |
|---|---|
| AWS-031, AWS-032 | Scanner: "UNKNOWN" or blank login becomes "no answer". Copy the corrected logic already in version 2.0.0 |
| AZR-019 | "UNKNOWN" already works. Handle blank; copy the 2.0.0 logic |
| AWS-019 | Find why the code says it checks the wrong resource. Fix it, or hide it if the data does not exist |
| AZR-005 | Check the account, not the log setting. First make the scanner say "no answer" when it could not read the settings |
| AZR-006 | Keep it for settings that exist but send logs nowhere. Accounts with no setting belong to AZR-005 |
| AZR-007, AZR-025, AWS-029, AWS-030, AWS-036 | Comparison is case-sensitive (`FAILED` is not `Failed`). Test with values as providers write them, then fix |

## Part 2: one rule per problem

Keep the newer rule and hide the older one. No carry-over.

| Keep | Hide | Needed first |
|---|---|---|
| AWS-001 | AWS_BEDROCK_GUARDRAIL_NOT_ATTACHED | Nothing |
| AZR-003 | AZURE_AI_LOCAL_AUTH_ENABLED | Nothing |
| AZR-010 | AZURE_RAI_POLICY_NON_BLOCKING_FILTER | Nothing |
| AWS-017 | AWS_BEDROCK_PUBLIC_KB_S3 | Copy the 2.0.0 bucket check. It stays quiet when AWS-024 applies, so put AWS-024's 2.0.0 live with it |
| AWS-002 | AWS_BEDROCK_WEAK_GUARDRAIL | Part 3 change |
| AZR-005 | AZURE_AI_DIAGNOSTIC_LOGGING_DISABLED | Part 1 change |

The kept rules keep their own severity. For public S3 and Azure logging that differs from the rule being hidden: CRITICAL becomes HIGH, and MEDIUM becomes HIGH.

The other seven older rules stay on, because their replacements are hidden.

## Part 3: names match checks

| Rule | Change |
|---|---|
| AWS-002 | Use the customer's minimum strength. No setting means HIGH |
| AWS-028 | Check provider **and** model, each against its list. Empty list means "unknown" |
| AWS-010 | Use AWS's real status list. New statuses are "unknown"; temporary ones are not failures |
| AWS-027 | Check AWS's list, then either check "not ACTIVE" or rename |
| AWS-011, 025, 026; AZR-004 | Rename: "has no customer-managed key" |
| AWS-014, 015 | Rename: "has no grounding filter", "has no denied topics" |
| AZR-008 | Rename: "has no owner tag" |
| AWS-003, AWS-033, AZR-007 (health) | Rename to the states really checked |

Remove the `approvedBaseline` setting from AWS-011, 014, 015, 025, 026 and AZR-004, if nothing reads it.

## Part 4: no overclaiming

For every rule touched above, plus AWS-004, 012, 020 and AZR-011, correct the text:
- **Description:** what we read, in one sentence. Say "is configured", never "is protected" or "is effective".
- **True and false statements:** one line each.
- **Fix steps:** which setting to change and how to check it. This replaces the generic sentence.

Text only. No new labels on screens.

## Tests

For every rule whose logic or data changes: pass, fail, missing data, old data, no permission. Missing, old or denied data is never pass or fail. Use values written as AWS and Azure return them. For text-only changes, existing tests must still pass.

Also test that severities and XSP rules are the same before and after V40.

Add each rule to `AI Policies/AI rules.docx`.

## Delivery

| PR | Parts | Rough size |
|---|---|---|
| 3 | 1 and 2 | 1 to 1.5 weeks |
| 4 | 3 and 4 | 1 week |
| **Total** | | **About 2 to 2.5 weeks, one developer** |

If PR 4 needs its own database change, it is V41.

## Done when

1. No rule in this plan has a name that says more than it checks.
2. One planted fault gives one finding for each of the six pairs.
3. Unread data gives "unknown" in every changed rule.
4. Severities and attack paths are unchanged.

## Left for later

Severity review, attack paths, showing "configured / enforced / tested" labels on screens, the 43 preview versions not named here, real-account tests, accuracy reviews, and the wrong-region scan-permission check.
